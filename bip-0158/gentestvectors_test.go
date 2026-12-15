package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteTestVectors(t *testing.T) {
	const existing = "[\n[\"existing vector\"]\n]\n"
	const generated = "[\n[\"new vector\"]\n]\n"
	generationErr := errors.New("generation failed after writing a row")

	for _, tc := range []struct {
		name    string
		wantErr error
		want    string
	}{
		{name: "failed generation preserves existing vectors", wantErr: generationErr, want: existing},
		{name: "successful generation replaces existing vectors", want: generated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "testnet-19.json")
			if err := os.WriteFile(path, []byte(existing), 0644); err != nil {
				t.Fatal(err)
			}

			err := writeTestVectors(path, func(writer *JSONTestWriter) error {
				if err := writer.WriteComment("new vector"); err != nil {
					return err
				}
				return tc.wantErr
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("writeTestVectors returned %v, want %v", err, tc.wantErr)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("output = %q, want %q", got, tc.want)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("output directory contains %d entries, want only the vector file", len(entries))
			}
		})
	}
}

func TestWriteTestVectorsNewFileMode(t *testing.T) {
	dir := t.TempDir()
	reference := filepath.Join(dir, "reference.json")
	if err := os.WriteFile(reference, nil, 0666); err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(reference)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "testnet-19.json")
	if err := writeTestVectors(path, func(writer *JSONTestWriter) error {
		return writer.WriteComment("new vector")
	}); err != nil {
		t.Fatal(err)
	}
	got, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode().Perm() != want.Mode().Perm() {
		t.Fatalf("new output mode = %04o, want %04o", got.Mode().Perm(), want.Mode().Perm())
	}
}
