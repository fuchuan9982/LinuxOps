package hosts

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	list, err := Parse(strings.NewReader("group,name,host,port,user\nUbuntu生产,web-01,192.0.2.10,22,ubuntu\n# 注释\n,db-01,192.0.2.20,,rocky\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 hosts, got %d", len(list))
	}
	if list[0].Label() != "Ubuntu生产/web-01" || list[0].Port != 22 {
		t.Fatalf("unexpected first host: %+v", list[0])
	}
	if list[1].Port != 22 {
		t.Fatalf("default port want 22, got %d", list[1].Port)
	}
}

func TestParseColumnOrderAndErrors(t *testing.T) {
	list, err := Parse(strings.NewReader("user,host\nubuntu,10.0.0.1\n"))
	if err != nil || len(list) != 1 {
		t.Fatalf("reordered header: %v %v", list, err)
	}
	if _, err := Parse(strings.NewReader("host,port\n10.0.0.1,22\n")); err == nil {
		t.Fatal("missing user column should error")
	}
	if _, err := Parse(strings.NewReader("host,user,port\n10.0.0.1,ubuntu,99999\n")); err == nil {
		t.Fatal("invalid port should error")
	}
	if _, err := Parse(strings.NewReader("host,user\n,ubuntu\n")); err == nil {
		t.Fatal("empty host should error")
	}
}
