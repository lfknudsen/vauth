package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	pw "vauth/protobuf"

	"github.com/atotto/clipboard"
	"github.com/gitrgoliveira/go-fileencrypt"
	_ "github.com/gitrgoliveira/go-fileencrypt/secure"
	"github.com/lmorg/readline/v4"
	"github.com/manifoldco/promptui"
	"github.com/sqweek/dialog"
	"google.golang.org/protobuf/proto"
)

const SearchEntryListSize = 5

func getExecDir() string {
	executable, err := os.Executable()
	fail("Error getting executable", err)
	return filepath.Dir(executable)
}

var execDir = getExecDir()

func main() {
	filename := getRecentFile()
	filename = filePrompt(filename)
	file := openFile(filename)
	fmt.Printf("Number of password entries: %d.\n", len(file.entries))
	actionPrompt(&file)
}

func filePrompt(recent string) (filename string) {
	options := make([]string, 0, 4)
	if recent != "" {
		options = append(options, "Open "+filepath.Base(recent))
	}
	options = append(options, "Choose file", "Create new file", "Exit")

	for {
		prompt := promptui.Select{
			Label:     "Select command",
			Items:     options,
			IsVimMode: false,
			Size:      4,
		}
		_, selection, err := prompt.Run()
		if err != nil {
			os.Exit(0)
		}
		switch selection {
		case "Choose file":

			filename, err = dialog.File().Filter("Vauth Password File", "vpf").SetStartDir(".").Load()
			if err != nil {
				continue
			}
			if filepath.Ext(filename) != ".vpf" {
				filename += ".vpf"
			}
			return filename
		case "Create new file":
			filename, err = dialog.File().Filter("Vauth Password File", "vpf").SetStartDir(".").Save()
			if err != nil {
				continue
			}
			if filepath.Ext(filename) != ".vpf" {
				filename += ".vpf"
			}
			createFile(filename)
			return filename
		case "Exit":
			os.Exit(0)
		default:
			return recent
		}
	}
}

func createFile(filename string) passwordFile {
	print("Creating new file.")
	pw := enterPassword(false)
	print("Generating salt...")
	salt, err := fileencrypt.GenerateSalt(fileencrypt.DefaultSaltSize)
	fail("Error generating salt", err)

	print("Hashing password...")
	key, err := fileencrypt.DeriveKeyArgon2(pw.toBytes(), salt,
		1, 2*1024*1024, 4, 32)
	fail("Error hashing password", err)
	defer fileencrypt.ZeroKey(key)

	outputStruct := newPasswordFile(salt, key, filename)
	serialised, err := outputStruct.proto()
	fail("Error serialising file", err)

	err = os.WriteFile(filename, serialised, 0600)
	fail("Error writing file", err)

	return outputStruct
}

func enterPassword(skipCheck bool) hiddenString {
	fmt.Println("Enter password:")
	inst := readline.NewInstance()
	inst.SetPrompt("*> ")
	inst.HistoryAutoWrite = false
	inst.PasswordMask = ' '
	for {
		str1, err := inst.Readline()
		fail("Error entering password", err)

		str1 = strings.TrimSpace(str1)
		if str1 == "" {
			continue
		}
		if !skipCheck {
			fmt.Println("Re-enter password:")
			str2, err := inst.Readline()
			fail("Error re-entering password", err)
			str2 = strings.TrimSpace(str2)
			if str1 != str2 {
				_, _ = fmt.Fprintln(os.Stderr, "Passwords were not identical. Please try again.")
				continue
			}
		}
		return hide(str1)
	}
}

func enterPasswordOrBlank() hiddenString {
	for {
		fmt.Println("Enter password or leave blank to not change:")
		inst := readline.NewInstance()
		inst.SetPrompt("*> ")
		inst.HistoryAutoWrite = false
		inst.PasswordMask = ' '
		str1, err := inst.Readline()
		fail("Error entering password", err)
		str1 = strings.TrimSpace(str1)
		if str1 == "" {
			return empty()
		}
		fmt.Println("Re-enter password:")
		str2, err := inst.Readline()
		fail("Error re-entering password", err)
		str2 = strings.TrimSpace(str2)
		if str1 == str2 {
			return hide(str1)
		}
		_, _ = fmt.Fprintln(os.Stderr, "Passwords were not identical. Please try again.")
	}
}

func fail(situation string, err error) {
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", situation, err)
		os.Exit(1)
	}
}

func print(msg ...any) {
	fmt.Println(msg...)
}

func openFile(filename string) passwordFile {
	print("Opening password file.")

	contents, err := os.ReadFile(filename)
	fail("Error opening file", err)

	encryptedFile := pw.EncryptedFile{}
	err = proto.Unmarshal(contents, &encryptedFile)
	fail("Error deserialising file", err)

	password := enterPassword(true)
	print("Hashing password...")
	key, err := fileencrypt.DeriveKeyArgon2(password.toBytes(), encryptedFile.GetSalt(),
		1, 2*1024*1024, 4, 32)
	defer fileencrypt.ZeroKey(key)
	fail("Error deriving key", err)

	content := make([]byte, 0, 1024000)
	defer fileencrypt.ZeroKey(content)
	writer := ByteWriter{
		out: &content,
	}
	reader := bytes.NewReader(encryptedFile.GetPayload())

	print("Decrypting payload...")
	err = fileencrypt.DecryptStream(context.Background(), reader, writer, key)
	fail("Error decrypting stream", err)

	var payload pw.Payload
	err = proto.Unmarshal(content, &payload)
	protoEntries := payload.GetEntryMap()
	entries := make([]entry, len(protoEntries))
	for i, protoEntry := range protoEntries {
		entries[i] = fromProto(protoEntry)
	}
	file := passwordFile{
		signature:    encryptedFile.GetSignature(),
		salt:         encryptedFile.GetSalt(),
		passwordHash: key,
		entries:      entries,
		filename:     filename,
	}
	return file
}

type ByteWriter struct {
	out *[]byte
}

func (w ByteWriter) Write(p []byte) (int, error) {
	*w.out = append(*w.out, p...)
	return len(p), nil
}

type ByteReader struct {
	out *[]byte
}

func (w ByteReader) Read(p []byte) (int, error) {
	*w.out = append(*w.out, p...)
	return len(p), nil
}

func titleIndex(entries []entry, title string) int {
	for i := range entries {
		if entries[i].title == title {
			return i
		}
	}
	return -1
}

func actionPrompt(pw *passwordFile) {
	for {
		var options []string
		if len(pw.entries) == 0 {
			options = []string{
				"New",
				"Exit",
			}
		} else {
			options = []string{
				"Find",
				"New",
				"Edit",
				"Delete",
				"Exit",
			}
		}
		prompt := promptui.Select{
			Label:     "Select command",
			Items:     options,
			IsVimMode: false,
			Size:      len(options),
		}
		_, selection, err := prompt.Run()
		if err != nil {
			return
		}
		switch selection {
		case "Find":
			i := searchPrompt(pw.entries)
			if i < 0 || i >= len(pw.entries) {
				continue
			}
			clipboardUpdated := getValuePrompt(pw.entries[i])
			if clipboardUpdated {
				fmt.Println("Clipboard updated.")
			} else {
				fmt.Println("Nothing was copied to clipboard.")
			}
		case "New":
			fmt.Println()
			e := newEntryPrompt()
			index := titleIndex(pw.entries, e.title)
			if index >= 0 {
				promptText := fmt.Sprintf("An entry with title '%s' already exists. Overwrite it?", e.title)
				shouldOverwrite := yesOrNo(promptText, false)
				if shouldOverwrite {
					pw.entries[index] = e
					saveFile(pw)
				}
			} else {
				pw.entries = append(pw.entries, e)
				saveFile(pw)
			}
		case "Edit":
			fmt.Println()
			changed := false
			pw, changed = editEntryPrompt(pw)
			if changed {
				saveFile(pw)
			} else {
				fmt.Println("No changes were made.")
			}
		case "Delete":
			i := searchPrompt(pw.entries)
			if i < 0 || i >= len(pw.entries) {
				continue
			}
			promptText := fmt.Sprintf("\033[91mDelete '\033[0m\033[93m%s\033[0m\033[91m'?\033[0m",
				pw.entries[i].title)
			shouldDelete := yesOrNo(promptText, false)
			if shouldDelete {
				if i == 0 && len(pw.entries) == 1 {
					pw.entries = []entry{}
				} else if i == 0 && len(pw.entries) > 1 {
					pw.entries = pw.entries[1:]
				} else if i == len(pw.entries)-1 {
					pw.entries = pw.entries[:len(pw.entries)]
				} else {
					pw.entries = append(pw.entries[:i], pw.entries[i+1:]...)
				}
				fmt.Println("Deleted entry.")
				saveFile(pw)
			}
		default:
			return
		}
	}
}

func searchPrompt(entries []entry) int {
	search := promptui.Select{
		Label:             "Choose entry",
		Items:             entries,
		IsVimMode:         false,
		StartInSearchMode: true,
		Size:              SearchEntryListSize,
		Searcher: func(input string, index int) bool {
			if index < 0 || index >= len(entries) {
				return false
			}
			if strings.Contains(entries[index].title, input) {
				return true
			}
			for _, url := range entries[index].urls {
				if strings.Contains(url, input) {
					return true
				}
			}
			return false
		},
	}
	i, _, err := search.Run()
	fmt.Println()
	if err != nil {
		return -1
	}
	return i
}

func enterText(category string) string {
	fmt.Printf("Enter %s:\n", category)
	inst := readline.NewInstance()
	inst.SetPrompt("> ")
	var err error
	response := ""
	for response == "" {
		response, err = inst.Readline()
		fail(fmt.Sprintf("Error entering %s:", category), err)
		response = strings.TrimSpace(response)
	}
	return response
}

func enterTextCancellable(category string) string {
	fmt.Printf("Enter %s, or \":cancel\" to cancel:\n", category)
	inst := readline.NewInstance()
	inst.SetPrompt("> ")
	var err error
	response := ""
	for response == "" {
		response, err = inst.Readline()
		fail(fmt.Sprintf("Error entering %s:", category), err)
		response = strings.TrimSpace(response)
		if response == ":cancel" {
			return ""
		}
	}
	return response
}

func enterTextOrBlank(category string) string {
	fmt.Printf("Enter %s or leave blank:\n", category)
	inst := readline.NewInstance()
	inst.SetPrompt("> ")
	response, err := inst.Readline()
	fail(fmt.Sprintf("Error entering %s:", category), err)
	response = strings.TrimSpace(response)
	return response
}

func yesOrNo(msg string, defaultChoice bool) bool {
	inst := readline.NewInstance()
	if defaultChoice {
		fmt.Println(msg + " [Y/n]")
	} else {
		fmt.Println(msg + " [y/N]")
	}
	inst.SetPrompt("> ")
	for {
		response, err := inst.Readline()
		fail("Error understanding user input", err)
		response = strings.ToLower(strings.TrimSpace(response))
		if response == "" {
			return defaultChoice
		}
		if response == "y" {
			return true
		}
		if response == "n" {
			return false
		}
		_, _ = fmt.Fprintf(os.Stderr, "Invalid answer '%s'.\n", response)
	}
}

func newEntryPrompt() entry {
	title := enterText("title")
	username := enterTextOrBlank("username")
	password := enterPassword(false)
	shouldEnterWebsite := yesOrNo("Attach a URL?", true)
	websites := make([]string, 0, 1)
	for shouldEnterWebsite {
		website := enterTextCancellable("URL")
		if website == "" {
			break
		}
		websites = append(websites, website)
		shouldEnterWebsite = yesOrNo("Attach another URL?", false)
	}
	description := enterTextOrBlank("description")

	e := entry{
		title:       title,
		username:    hide(username),
		password:    password,
		urls:        websites,
		description: description,
	}
	return e
}

func saveFile(file *passwordFile) {
	buffer, err := file.proto()
	fail("Error while serialising password file structure to binary format", err)
	err = os.WriteFile(file.filename, buffer, 0644)
	fail(fmt.Sprintf("Error while writing password file '%s' to disk", file.filename), err)
}

func enterTextWithDefault(category string) string {
	inst := readline.NewInstance()
	inst.SetPrompt("> ")
	inst.HintText = func(r []rune, i int) []rune {
		return []rune(fmt.Sprintf("Enter %s or leave blank", category))
	}
	response, err := inst.Readline()
	fail(fmt.Sprintf("Error entering %s", category), err)
	response = strings.TrimSpace(response)
	return response
}

func editEntryPrompt(file *passwordFile) (*passwordFile, bool) {
	edited := false
	selection := searchPrompt(file.entries)
	if selection < 0 || selection >= len(file.entries) {
		return file, false
	}
	entry := file.entries[selection]
	originalTitle := entry.title
	title := enterTextWithDefault("title")
	if title != "" {
		if title != originalTitle {
			found := false
			for i := range file.entries {
				if file.entries[i].title == title {
					found = true
					break
				}
			}
			if found {
				_, _ = fmt.Fprintf(os.Stderr, "Error editing entry title: Another entry already exists with title '%s'.\n", title)
				return file, false
			}
		}
		edited = true
		entry.title = title
	}

	usernameText := enterTextWithDefault("username")
	if usernameText != "" {
		edited = true
		entry.username = hide(usernameText)
	}

	password := enterPasswordOrBlank()
	if !password.isBlank() {
		edited = true
		entry.password = password
	}

	description := enterTextWithDefault("description")
	if description != "" {
		edited = true
		entry.description = description
	}

	urls := adjustWebsites(entry.urls)
	if !slices.Equal(entry.urls, urls) {
		edited = true
		entry.urls = urls
	}

	if edited {
		file.entries[selection] = entry
	}
	return file, edited
}

func adjustWebsites(urls []string) []string {
	for {
		adjustment := adjustWebsiteListPrompt()
		switch adjustment {
		case "Add":
			newWebsite := enterTextCancellable("website URL")
			if newWebsite != "" {
				urls = append(urls, newWebsite)
			}
		case "Edit":
			urls = editWebsiteListPrompt(urls)
		case "Done":
			return urls
		default:
			_, _ = fmt.Fprintf(os.Stderr, "Unrecognised command for adjusting website list: %s", adjustment)
			continue
		}
	}
}

func adjustWebsiteListPrompt() string {
	options := []string{"Add", "Edit", "Done"}
	prompt := promptui.Select{
		Label:     "Do what with websites",
		Items:     options,
		IsVimMode: false,
		Size:      len(options),
	}
	_, selection, err := prompt.Run()
	fail("Error selecting a command for website addition/editing", err)
	return selection
}

func editWebsiteListPrompt(urls []string) []string {
	for {
		cancelOption := "[Cancel]"
		options := append(urls, cancelOption)
		prompt := promptui.Select{
			Label: fmt.Sprintf("Select website to edit, or %s to finish making changes",
				cancelOption),
			Items:     options,
			IsVimMode: false,
			Size:      len(options),
		}
		i, websiteSelection, err := prompt.Run()
		fail("Error selecting a website to edit", err)
		if websiteSelection == cancelOption {
			return urls
		}
		options = []string{"Edit", "Delete", "Cancel"}
		prompt = promptui.Select{
			Label:     "Select command",
			Items:     options,
			IsVimMode: false,
			Size:      len(options),
		}
		_, selection, err := prompt.Run()
		fail("Error selecting a command to enact on a chosen website", err)
		switch selection {
		case "Edit":
			edit := enterTextWithDefault("website URL")
			if edit != "" {
				urls[i] = edit
			}
		case "Delete":
			if i == 0 && len(urls) == 1 {
				urls = []string{}
			} else if i == 0 && len(urls) > 1 {
				urls = urls[1:]
			} else if i == len(urls)-1 {
				urls = urls[:len(urls)-1]
			} else {
				urls = append(urls[:i], urls[i+1:]...)
			}
		default:
			continue
		}
	}
}

func getValuePrompt(e entry) (clipboardUpdated bool) {
	for range SearchEntryListSize {
		fmt.Println()
	}
	fmt.Printf("\033[94m%s\033[0m", e.title)
	if e.description != "" {
		fmt.Printf(":\n\033[1mDescription:\033[0m %s\n", e.description)
	} else {
		fmt.Println()
	}
	fmt.Print("\033[1mUsername:\033[0m ")
	if e.username.isBlank() {
		fmt.Println("<none>")
	} else {
		fmt.Println(e.username.get())
	}
	fmt.Print("\033[1mPassword:\033[0m ")
	if e.password.isBlank() {
		fmt.Println("<none>")
	} else {
		fmt.Println(e.password.String())
	}
	fmt.Println()

	options := []string{"Copy password", "Copy username", "Cancel"}
	prompt := promptui.Select{
		Label:     "Select an option",
		Items:     options,
		IsVimMode: false,
		Size:      len(options),
	}
	_, selection, err := prompt.Run()
	if err != nil {
		return false
	}
	switch selection {
	case "Copy password":
		if !e.password.isBlank() {
			clipboard.WriteAll(e.password.get())
			return true
		}
		return false
	case "Copy username":
		if !e.username.isBlank() {
			clipboard.WriteAll(e.username.get())
			return true
		}
		return false
	default:
		return false
	}
}
