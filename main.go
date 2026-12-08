package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	pw "vauth/protobuf"

	"github.com/gitrgoliveira/go-fileencrypt"
	_ "github.com/gitrgoliveira/go-fileencrypt/secure"
	"github.com/lmorg/readline/v4"
	"github.com/manifoldco/promptui"
	"github.com/sqweek/dialog"
	"golang.org/x/crypto/argon2"
	"google.golang.org/protobuf/proto"
)

func getExecDir() string {
	executable, err := os.Executable()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error getting executable: %v\n", err)
		os.Exit(1)
	}
	return filepath.Dir(executable)
}

var execDir = getExecDir()

func main() {
	filename := getRecentFile()
	filename = filePrompt(filename)

	file, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error opening file: %v\n", err)
		os.Exit(1)
	}
	defer closeFile(file)
}

func closeFile(file *os.File) {
	if file != nil {
		_ = file.Close()
	}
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
			filename, err = dialog.File().Filter("Vauth Password File", "vpf").Load()
			if err != nil {
				continue
			}
			return filename
		case "Create new file":
			filename, err = dialog.File().Filter("Vauth Password File", "vpf").Save()
			if err != nil {
				continue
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
	salt, err := fileencrypt.GenerateSalt(fileencrypt.DefaultSaltSize)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error generating salt: %v\n", err)
		os.Exit(1)
	}
	hashed := argon2.IDKey(pw.toBytes(), salt, 1, 2*1024*1024, 4, 32)
	outputStruct := newPasswordFile(salt, hashed)
	serialised, err := outputStruct.proto()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error serialising file: %v\n", err)
		os.Exit(1)
	}
	err = os.WriteFile(filename, serialised, 0600)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error writing file: %v\n", err)
		os.Exit(1)
	}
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
		str, _ := inst.Readline()
		response.hide(strings.TrimSpace(str))
	}
	return response
}

func fail(situation string, err error) {
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s%v\n", situation, err)
		os.Exit(1)
	}
}

func openFile(filename string) passwordFile {
	contents, err := os.ReadFile(filename)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error opening file: %v\n", err)
		os.Exit(1)
	}
	encryptedFile := pw.EncryptedFile{}
	err = proto.Unmarshal(contents, &encryptedFile)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error deserialising file: %v\n", err)
		os.Exit(1)
	}

	password := enterPassword()
	key, err := fileencrypt.DeriveKeyArgon2(password.toBytes(), encryptedFile.GetSalt(),
		1, 2*1024*1024, 4, 32)
	defer fileencrypt.ZeroKey(key)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error deriving key: %v\n", err)
		os.Exit(1)
	}

	content := make([]byte, 0, 1024000)
	defer fileencrypt.ZeroKey(content)
	writer := ByteWriter{
		out: &content,
	}
	reader := bytes.NewReader(encryptedFile.GetPayload())
	err = fileencrypt.DecryptStream(context.Background(), reader, writer, key)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error decrypting stream: %v\n", err)
		os.Exit(1)
	}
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
