package main

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	pw "vauth/protobuf"

	"github.com/gitrgoliveira/go-fileencrypt"
	_ "github.com/gitrgoliveira/go-fileencrypt/secure"
	"github.com/lmorg/readline/v4"
	"github.com/manifoldco/promptui"
	"github.com/sqweek/dialog"
	"google.golang.org/protobuf/proto"
)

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
			Label:     "Select command:",
			Items:     options,
			IsVimMode: false,
			Size:      4,
		}
		_, selection, _ := prompt.Run()
		var err error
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
	pw := enterPassword()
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

func enterPassword() hiddenString {
	fmt.Println("Enter password:")
	inst := readline.NewInstance()
	inst.SetPrompt("*>")
	inst.HistoryAutoWrite = false
	inst.PasswordMask = ' '
	response := empty()
	for response.isEmpty() {
		str, err := inst.Readline()
		fail("Error entering password", err)
		response.hide(strings.TrimSpace(str))
	}
	return response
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
	contents, err := os.ReadFile(filename)
	fail("Error opening file", err)

	encryptedFile := pw.EncryptedFile{}
	err = proto.Unmarshal(contents, &encryptedFile)
	fail("Error deserialising file", err)

	password := enterPassword()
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
	entries := map[string]*entry{}
	for k, v := range protoEntries {
		entries[k] = fromProto(v)
	}
	file := passwordFile{
		signature:    encryptedFile.GetSignature(),
		salt:         encryptedFile.GetSalt(),
		passwordHash: encryptedFile.GetPwHash(),
		entries:      entries,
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

func actionPrompt(pw *passwordFile) {
	options := []string{
		"Search",
		"New",
		"Edit",
		"Delete",
		"Exit",
	}

	for {
		prompt := promptui.Select{
			Label:     "Select command:",
			Items:     options,
			IsVimMode: false,
			Size:      len(options),
		}
		_, selection, _ := prompt.Run()

		switch selection {
		case "Search":
			entries := slices.Collect(maps.Values(pw.entries))
			i := searchPrompt(entries)
			if i < 0 || i > len(entries) {
				continue
			}
			fmt.Printf("%s", entries[i])
		case "New":
			e := newEntryPrompt()
			_, found := pw.entries[e.title]
			if found {
				promptText := fmt.Sprintf("An entry with title '%s' already exists. Overwrite it?", e.title)
				shouldOverwrite := yesOrNo(promptText, false)
				if shouldOverwrite {
					pw.entries[e.title] = e
					saveFile(pw)
				}
			} else {
				pw.entries[e.title] = e
				saveFile(pw)
			}
		}
	}
}

func searchPrompt(entries []*entry) int {
	search := promptui.Select{
		Label:             "Choose entry:",
		Items:             entries,
		IsVimMode:         false,
		StartInSearchMode: true,
		Size:              5,
		Searcher: func(input string, index int) bool {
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
	i, _, _ := search.Run()
	return i
}

func enterText(category string) string {
	fmt.Printf("Enter %s:\n", category)
	inst := readline.NewInstance()
	inst.SetPrompt(">")
	var err error
	response := ""
	for response != "" {
		response, err = inst.Readline()
		fail("Error entering password", err)
		response = strings.TrimSpace(response)
	}
	return response
}

func enterTextCancellable(category string) string {
	fmt.Printf("Enter %s, or \":cancel\" to cancel:\n", category)
	inst := readline.NewInstance()
	inst.SetPrompt(">")
	var err error
	response := ""
	for response != "" {
		response, err = inst.Readline()
		fail("Error entering password", err)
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
	inst.SetPrompt(">")
	response, err := inst.Readline()
	fail("Error entering password", err)
	response = strings.TrimSpace(response)
	return response
}

func yesOrNo(msg string, defaultChoice bool) bool {
	fmt.Println(msg)
	inst := readline.NewInstance()
	promptText := "Y/n"
	if defaultChoice {
		promptText = "y/N"
	}
	inst.SetPrompt(promptText)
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

func newEntryPrompt() *entry {
	title := enterText("title")
	username := enterTextOrBlank("username")
	password := enterPassword()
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
	return &e
}

func saveFile(file *passwordFile) {
	buffer, err := file.proto()
	fail("Error while serialising password file structure to binary format", err)
	err = os.WriteFile(file.filename, buffer, 0644)
	fail("Error while writing password file to disk", err)
}
