package mux

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Echo a payload through an smux session pair over net.Pipe: proves the
// WriteBuffers path frames data correctly end to end.
func TestSMUXWriteBuffersRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	cfg := &Config{}
	srv := make(chan Session, 1)
	go func() { s, _ := ServerSession(b, cfg); srv <- s }()
	cli, err := ClientSession(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-srv
	go func() {
		c, err := ss.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c)
	}()
	c, err := cli.GetConn()
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320KB, many frames
	go c.Write(payload)
	got := make([]byte, len(payload))
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if _, ok := interface{}(&writeBuffersConn{}).(interface {
		WriteBuffers([][]byte) (int, error)
	}); !ok {
		t.Fatal("no WriteBuffers")
	}
}
