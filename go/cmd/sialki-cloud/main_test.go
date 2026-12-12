package main

import "testing"

func TestBind(t *testing.T) {
	if allowed("0.0.0.0:443", false) || allowed("localhost:80", false) || !allowed("127.0.0.1:80", false) || !allowed("[::1]:80", false) || !allowed("10.0.0.1:80", true) {
		t.Fatal("listener policy")
	}
}
