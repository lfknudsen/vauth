package main

import (
	"encoding/binary"
	"vauth/protobuf"

	"google.golang.org/protobuf/proto"
)

var signature = string(":vauth:")

type passwordFile struct {
	signature    string
	salt         []byte
	passwordHash []byte
	entries      []entry
}

func newPasswordFile(salt []byte, pwHash hiddenString) passwordFile {
	return passwordFile{
		signature:    signature,
		salt:         salt,
		passwordHash: pwHash.toBytes(),
		entries:      []entry{},
	}
}

func (file passwordFile) proto() ([]byte, error) {
	salt := string(file.salt)
	hash := string(file.passwordHash)
	entries := make([]*pw.Entry, 0, len(file.entries))
	for _, e := range file.entries {
		entries = append(entries, e.proto())
	}
	out := pw.File_builder{
		Signature: &file.signature,
		Salt:      &salt,
		Hash:      &hash,
		Entries:   entries,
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
