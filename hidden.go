package main

import "strings"

// Struct to keep a string value hidden and unprintable unless explicitly done so.
type hiddenString struct {
	val string
}

// String is overridden to prevent the backing string from being printed
func (hs *hiddenString) String() string {
	return "<---string--->"
}

// get reveals the hidden backing string.
func (hs *hiddenString) get() string {
	return hs.val
}

// empty is a constructor which hides an empty backing string.
func empty() hiddenString {
	return hiddenString{val: ""}
}

// hide is a constructor which hides the given string.
func hide(str string) hiddenString {
	return hiddenString{val: str}
}

func hideFirst(str string, _ any) hiddenString {
	return hiddenString{val: str}
}

// isEmpty returns true if the backing string is empty, and false otherwise.
func (hs *hiddenString) isEmpty() bool {
	return len(hs.val) == 0
}

// isBlank returns true if the backing string contains no non-whitespace characters.
func (hs *hiddenString) isBlank() bool {
	return len(strings.TrimSpace(hs.val)) == 0
}

// hide hides the first given string, and discards any other values.
// The point is that this can receive the output of readline.
func (hs *hiddenString) hide(str string, _ ...any) {
	hs.val = str
}

// toBytes clears the backing string and returns it as a byte array.
func (hs *hiddenString) toBytes() []byte {
	out := []byte(hs.val)
	hs.val = ""
	return out
}

// hiddenBytes is a byte-version of hiddenString
type hiddenBytes struct {
	val []byte
}

func (hs *hiddenBytes) String() string {
	return "************"
}

func (hs *hiddenBytes) get() []byte {
	return hs.val
}

func hideBytes(str []byte, _ any) hiddenBytes {
	return hiddenBytes{val: str}
}
