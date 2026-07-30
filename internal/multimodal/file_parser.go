package multimodal

import (
	"errors"
	"github.com/ledongthuc/pdf"
	"io"
	"os"
	"strings"
)

const maxExtractedTextBytes = 10 << 20

func ParseFile(filePath string) (string, error) {
	if strings.HasSuffix(strings.ToLower(filePath), ".pdf") {
		f, r, err := pdf.Open(filePath)
		if err != nil {
			return "", err
		}
		defer f.Close()
		reader, err := r.GetPlainText()
		if err != nil {
			return "", err
		}
		b, err := readLimited(reader)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if strings.HasSuffix(strings.ToLower(filePath), ".txt") {
		b, err := readTextFile(filePath)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if strings.HasSuffix(strings.ToLower(filePath), ".md") {
		b, err := readTextFile(filePath)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	return "", nil
}

func readTextFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readLimited(file)
}

func readLimited(reader io.Reader) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(reader, maxExtractedTextBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxExtractedTextBytes {
		return nil, errors.New("extracted text exceeds limit")
	}
	return content, nil
}
