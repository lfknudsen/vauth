all:
	go build; install

proto: protobuf/pw.proto
	protoc --go_out=. --go_opt=paths=source_relative protobuf/pw.proto