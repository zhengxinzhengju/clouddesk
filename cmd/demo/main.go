// Command demo runs the end-to-end CloudDesk walkthrough: management plane,
// signaling server, instance registration, power on, join, media/data channel
// usage, one real file transfer and the audit summary — all in one process.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/clouddesk/clouddesk/internal/demo"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	result, err := demo.Run(ctx, demo.Options{})
	if err != nil {
		log.Fatalf("demo failed: %v", err)
	}

	start := result.Events[0].At
	fmt.Printf("== CloudDesk end-to-end demo (%d events, %s total) ==\n", len(result.Events), result.Duration.Round(time.Millisecond))
	for _, event := range result.Events {
		fmt.Printf("[%8.3fs] %-20s %s\n", event.At.Sub(start).Seconds(), event.Kind, event.Detail)
	}

	fmt.Printf("\n== Audit trail (%d events, newest first) ==\n", len(result.Audit))
	for _, event := range result.Audit {
		stamp := time.UnixMilli(event.TimestampMs).Format("15:04:05.000")
		fmt.Printf("%s  %-20s instance=%-16s actor=%-14s ip=%-12s %s\n",
			stamp, event.Type, event.InstanceID, event.Actor, event.IP, event.Detail)
	}

	fmt.Printf("\nSession: %s\nFile: %d bytes, SHA256 %s\n", result.SessionID, result.FileSize, result.FileSHA256)
	if len(result.Audit) < 5 {
		fmt.Fprintf(os.Stderr, "warning: expected at least 5 audit events, got %d\n", len(result.Audit))
		os.Exit(1)
	}
}
