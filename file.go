package main

import (
	"bytes"
	"context"
	"encoding/binary"

	"google.golang.org/protobuf/proto"

	"github.com/gitrgoliveira/go-fileencrypt"
	_ "github.com/gitrgoliveira/go-fileencrypt/secure"

	pw "vauth/protobuf"
)

var signature = string(":vauth:")

type passwordFile struct {
	signature    string
	salt         []byte
	passwordHash []byte
	entries      map[string]*entry
	filename     string
}

func newPasswordFile(salt []byte, pwHash []byte, filename string) passwordFile {
	return passwordFile{
		signature:    signature,
		salt:         salt,
		passwordHash: pwHash,
		entries:      map[string]*entry{},
		filename:     filename,
	}
}

func (file passwordFile) proto() ([]byte, error) {
	salt := file.salt
	hash := file.passwordHash
	entries := map[string]*pw.Entry{}
	for k, v := range file.entries {
		entries[k] = v.proto()
	}

	payloadBuilder := pw.Payload_builder{
		EntryMap: entries,
	}
	payload := payloadBuilder.Build()
	buffer, err := proto.Marshal(payload)
	fail("Error marshalling payload", err)

	reader := bytes.NewReader(buffer)
	encrypted := bytes.Buffer{}
	err = fileencrypt.EncryptStream(context.Background(), reader, &encrypted, hash)
	fail("Error encrypting payload stream", err)

	out := pw.EncryptedFile_builder{
		Signature: &file.signature,
		Salt:      salt,
		PwHash:    hash,
		Payload:   encrypted.Bytes(),
	}.Build()
	return proto.Marshal(out)
}

type entry struct {
	username    hiddenString
	password    hiddenString
	title       string
	urls        []string
	description string
}

func fromProto(protoEntry *pw.Entry) *entry {
	output := entry{
		username:    hide(protoEntry.GetUsername()),
		password:    hide(protoEntry.GetPassword()),
		title:       protoEntry.GetTitle(),
		urls:        protoEntry.GetUrls(),
		description: protoEntry.GetDescription(),
	}
	return &output
}

func (e entry) proto() *pw.Entry {
	return pw.Entry_builder{
		Username:    &e.username.val,
		Password:    &e.password.val,
		Title:       &e.title,
		Urls:        e.urls,
		Description: &e.description,
	}.Build()
}

func (e entry) String() string {
	return e.title
}

func (e entry) manualMarshal() []byte {
	username := []byte(e.username.get())
	usernameLength := make([]byte, 0, 8)
	_, err := binary.Encode(usernameLength, binary.LittleEndian, len(username))
	if err != nil {
		panic(err)
	}
	password := []byte(e.password.get())
	passwordLength := make([]byte, 0, 8)
	_, err = binary.Encode(usernameLength, binary.LittleEndian, len(password))
	if err != nil {
		panic(err)
	}
	totalLength := len(username) + len(password) +
		len(usernameLength) + len(passwordLength)
	totalLengthLength := make([]byte, 0, 8)
	_, err = binary.Encode(totalLengthLength, binary.LittleEndian, totalLength)
	if err != nil {
		panic(err)
	}

	out := make([]byte, 0, totalLength+len(totalLengthLength))
	out = append(out, totalLengthLength...)
	out = append(out, usernameLength...)
	out = append(out, passwordLength...)
	out = append(out, username...)
	out = append(out, password...)
	return out
}
