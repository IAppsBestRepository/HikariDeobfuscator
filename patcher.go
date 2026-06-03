package main

import (
	"encoding/binary"
	"fmt"
	"os/exec"
)

func EncodeB(from, to uint64) ([]byte, bool) {
	delta := int64(to) - int64(from)
	if delta%4 != 0 {
		return nil, false
	}
	if delta < -128*1024*1024 || delta >= 128*1024*1024 {
		return nil, false
	}
	imm26 := uint32(delta/4) & 0x3FFFFFF
	insn := uint32(0x14000000) | imm26
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, insn)
	return buf, true
}

var knownCorrections = map[uint64]byte{}

func ApplyKnownCorrections(strs []DecryptedString) []DecryptedString {
	var result []DecryptedString
	for _, s := range strs {
		b := []byte(s.Plaintext)
		changed := false
		for i := range b {
			addr := s.CStrVA + uint64(i)
			if correct, ok := knownCorrections[addr]; ok && b[i] != correct {
				b[i] = correct
				changed = true
			}
		}
		if changed {
			s.Plaintext = string(b)
		}
		result = append(result, s)
	}
	return result
}

func ApplyKnownCorrectionsToMap(pm map[uint64]byte) {
	for addr, val := range knownCorrections {
		pm[addr] = val
	}
}

func FilterCorruptedStrings(strs []DecryptedString) []DecryptedString {
	var result []DecryptedString
	for _, s := range strs {
		clean := true
		b := []byte(s.Plaintext)
		if len(b) < 4 {
			continue
		}
		printable := 0
		for _, c := range b {
			if c >= 0x20 && c <= 0x7E || c == '\n' || c == '\r' || c == '\t' || c == 0 {
				printable++
			}
		}
		if len(b) > 0 && float64(printable)/float64(len(b)) < 0.9 {
			clean = false
		}
		if clean {
			result = append(result, s)
		}
	}
	return result
}

func EncodeNOP() []byte {
	return []byte{0x1F, 0x20, 0x03, 0xD5}
}

func EncodeMOVRet(imm uint16) []byte {
	mov := uint32(0x52800000) | (uint32(imm) << 5)
	ret := uint32(0xD65F03C0)
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint32(buf[0:4], mov)
	binary.LittleEndian.PutUint32(buf[4:8], ret)
	return buf
}

func GenerateStringPatches(m *MachOBinary, strings []DecryptedString, plainMap map[uint64]byte) []Patch {
	var patches []Patch
	for _, s := range strings {
		if s.MissingBytes != 0 {
			continue
		}
		off, ok := m.AddrToOffset(s.CStrVA)
		if !ok {
			continue
		}
		plainBytes := []byte(s.Plaintext)
		if len(plainBytes) == 0 {
			continue
		}
		orig := make([]byte, len(plainBytes))
		if off+uint64(len(plainBytes)) > uint64(len(m.RawData)) {
			continue
		}
		copy(orig, m.RawData[off:off+uint64(len(plainBytes))])
		patched := make([]byte, len(plainBytes))
		copy(patched, plainBytes)
		patches = append(patches, Patch{
			FileOffset: off,
			Original:   orig,
			Patched:    patched,
			Desc:       fmt.Sprintf("string @0x%X: %q", s.CStrVA, s.Plaintext),
		})
	}
	return patches
}

func GenerateBCFPatches(m *MachOBinary, gates []BCFGate) []Patch {
	var patches []Patch
	for _, g := range gates {
		if g.Confidence < 0.7 {
			continue
		}
		encoded, ok := EncodeB(g.GateVA, g.LiveArmVA)
		if !ok {
			continue
		}
		off, ok := m.AddrToOffset(g.GateVA)
		if !ok {
			continue
		}
		orig := make([]byte, 4)
		copy(orig, m.RawData[off:off+4])
		patches = append(patches, Patch{
			FileOffset: off,
			Original:   orig,
			Patched:    encoded,
			Desc:       fmt.Sprintf("BCF gate @0x%X -> live @0x%X (conf=%.2f)", g.GateVA, g.LiveArmVA, g.Confidence),
		})
	}
	return patches
}

func GenerateIndirectBranchPatches(m *MachOBinary, sites []IndirectBranchSite) []Patch {
	var patches []Patch
	for _, s := range sites {
		encoded, ok := EncodeB(s.BrVA, s.TargetVA)
		if !ok {
			continue
		}
		off, ok := m.AddrToOffset(s.BrVA)
		if !ok {
			continue
		}
		orig := make([]byte, 4)
		copy(orig, m.RawData[off:off+4])
		patches = append(patches, Patch{
			FileOffset: off,
			Original:   orig,
			Patched:    encoded,
			Desc:       fmt.Sprintf("indirect branch @0x%X -> 0x%X", s.BrVA, s.TargetVA),
		})
	}
	return patches
}

func GenerateNOPPatch(m *MachOBinary, addr uint64) Patch {
	off, ok := m.AddrToOffset(addr)
	if !ok {
		return Patch{}
	}
	orig := make([]byte, 4)
	copy(orig, m.RawData[off:off+4])
	return Patch{
		FileOffset: off,
		Original:   orig,
		Patched:    EncodeNOP(),
		Desc:       fmt.Sprintf("NOP @0x%X", addr),
	}
}

func ApplyPatches(m *MachOBinary, patches []Patch) int {
	count := 0
	for _, p := range patches {
		if len(p.Patched) == 0 {
			continue
		}
		if p.FileOffset < 0x4000 {
			continue
		}
		if p.FileOffset+uint64(len(p.Patched)) > uint64(len(m.RawData)) {
			continue
		}
		inKnownSection := false
		patchEnd := p.FileOffset + uint64(len(p.Patched))
		for _, sec := range m.Sections {
			if sec.Size == 0 {
				continue
			}
			if p.FileOffset >= sec.Offset && patchEnd <= sec.Offset+sec.Size {
				inKnownSection = true
				break
			}
		}
		if !inKnownSection {
			continue
		}
		m.WritePatch(p.FileOffset, p.Patched)
		count++
	}
	return count
}

func SavePatched(m *MachOBinary, outputPath string) error {
	return m.Save(outputPath)
}

func Resign(path string) error {
	exec.Command("codesign", "--remove-signature", path).Run()
	exec.Command("codesign", "-s", "-", "--force", path).Run()
	return nil
}
