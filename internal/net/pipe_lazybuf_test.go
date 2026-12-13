package net

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

// TestPipeLazyBufferRoundTrip pushes bulk, idle gaps and tiny writes through
// Pipe over real TCP so pipeHalf switches between its small and big buffers
// in both directions, and checks every byte arrives in order.
func TestPipeLazyBufferRoundTrip(t *testing.T) {
	old := pipeIdleSwitch
	pipeIdleSwitch = 20 * time.Millisecond
	defer func() { pipeIdleSwitch = old }()

	tcpPair := func() (net.Conn, net.Conn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ch := make(chan net.Conn, 1)
		go func() { c, _ := ln.Accept(); ch <- c }()
		c1, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c1, <-ch
	}
	// clientA <-> pipeA ==Pipe== pipeB <-> clientB
	clientA, pipeA := tcpPair()
	pipeB, clientB := tcpPair()
	defer clientA.Close()
	defer clientB.Close()

	done := make(chan error, 1)
	go func() { done <- Pipe(context.Background(), pipeA, pipeB) }()

	chunk := func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		return b
	}
	// bulk, idle gap, tiny, idle gap, bulk, odd sizes
	plan := [][]byte{chunk(1 << 20), nil, chunk(7), nil, chunk(300 * 1024), chunk(2048), chunk(2049), nil, chunk(1)}

	run := func(src, dst net.Conn) error {
		var want bytes.Buffer
		errc := make(chan error, 1)
		go func() {
			for _, p := range plan {
				if p == nil {
					time.Sleep(60 * time.Millisecond)
					continue
				}
				want.Write(p)
				if _, err := src.Write(p); err != nil {
					errc <- err
					return
				}
			}
			errc <- nil
		}()
		total := 0
		for _, p := range plan {
			total += len(p)
		}
		got := make([]byte, total)
		dst.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(dst, got); err != nil {
			return err
		}
		if err := <-errc; err != nil {
			return err
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("data mismatch")
		}
		return nil
	}
	if err := run(clientA, clientB); err != nil {
		t.Fatalf("A->B: %v", err)
	}
	if err := run(clientB, clientA); err != nil {
		t.Fatalf("B->A: %v", err)
	}
	clientA.Close()
	clientB.Close()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Pipe did not return after both ends closed")
	}
}
