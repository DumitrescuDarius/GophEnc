package elf32

import (
	"encoding/binary"
	"fmt"
	"os"
)

// SStrip removes the unused ELF32 section header table and any trailing bytes
// beyond the highest program-header-referenced file range (like `sstrip`).
// The Linux kernel and dynamic loader only inspect Program Headers at runtime;
// the rest is gently yeeted into the void.
func SStrip(data []byte) ([]byte, error) {
	if len(data) < 52 {
		return nil, fmt.Errorf("file too small for ELF32 header")
	}
	if data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return nil, fmt.Errorf("not an ELF file")
	}
	if data[4] != 1 || data[5] != 1 {
		return nil, fmt.Errorf("expected 32-bit little-endian ELF")
	}

	phoff := binary.LittleEndian.Uint32(data[28:32])
	phentsize := uint32(binary.LittleEndian.Uint16(data[42:44]))
	phnum := uint32(binary.LittleEndian.Uint16(data[44:46]))

	if phnum == 0 || phentsize < 32 {
		return nil, fmt.Errorf("ELF has no program headers")
	}
	maxEnd := phoff + phnum*phentsize
	if int(maxEnd) > len(data) {
		return nil, fmt.Errorf("program header table extends past EOF")
	}

	for i := uint32(0); i < phnum; i++ {
		off := phoff + i*phentsize
		pOffset := binary.LittleEndian.Uint32(data[off+4 : off+8])
		pFilesz := binary.LittleEndian.Uint32(data[off+16 : off+20])
		if pFilesz > 0 {
			end := pOffset + pFilesz
			if end > maxEnd {
				maxEnd = end
			}
		}
	}
	if int(maxEnd) > len(data) {
		maxEnd = uint32(len(data))
	}

	out := make([]byte, maxEnd)
	copy(out, data[:maxEnd])
	// Zero e_shoff (32..36), e_shnum (48..50), e_shstrndx (50..52)
	binary.LittleEndian.PutUint32(out[32:36], 0)
	binary.LittleEndian.PutUint16(out[48:50], 0)
	binary.LittleEndian.PutUint16(out[50:52], 0)
	return out, nil
}

// SStripFile strips section headers and trailing bytes from an ELF32 executable in place.
func SStripFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	stripped, err := SStrip(data)
	if err != nil {
		return err
	}
	return os.WriteFile(path, stripped, 0755)
}
