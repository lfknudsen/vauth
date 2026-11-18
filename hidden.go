package main

type hiddenString struct {
	val string
}

func (hs hiddenString) String() string {
	return "<---string--->"
}

func (hs hiddenString) get() string {
	return hs.val
}

func empty() hiddenString {
	return hiddenString{val: ""}
}

func hide(str string) hiddenString {
	return hiddenString{val: str}
}

func hideFirst(str string, _ any) hiddenString {
	return hiddenString{val: str}
}

func (hs hiddenString) isEmpty() bool {
	return len(hs.val) == 0
}

func (hs hiddenString) hide(str string, _ ...any) {
	hs.val = str
}

func (hs hiddenString) toBytes() []byte {
	out := []byte(hs.val)
	hs.val = ""
	return out
}

type hiddenBytes struct {
	val []byte
}

func (hs hiddenBytes) String() string {
	return "************"
}

func (hs hiddenBytes) get() []byte {
	return hs.val
}

func hideBytes(str []byte, _ any) hiddenBytes {
	return hiddenBytes{val: str}
}
