package main

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
)

type MachOBinary struct {
	Path      string
	File      *macho.File
	RawData   []byte
	Sections  []MachoSection
	Symbols   map[string]uint64
	TextStart uint64
	TextEnd   uint64
}

func OpenMachO(path string) (*MachOBinary, error) {
	f, err := macho.Open(path)
	if err != nil {
		return nil, fmt.Errorf("macho.Open: %w", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("os.ReadFile: %w", err)
	}

	m := &MachOBinary{
		Path:    path,
		File:    f,
		RawData: raw,
		Symbols: make(map[string]uint64),
	}

	for _, sec := range f.Sections {
		data, _ := sec.Data()
		m.Sections = append(m.Sections, MachoSection{
			Name:   sec.Name,
			Seg:    sec.Seg,
			Addr:   sec.Addr,
			Size:   sec.Size,
			Offset: uint64(sec.Offset),
			Data:   data,
		})
		if sec.Name == "__text" && sec.Seg == "__TEXT" {
			m.TextStart = sec.Addr
			m.TextEnd = sec.Addr + sec.Size
		}
	}

	if f.Symtab != nil {
		for _, sym := range f.Symtab.Syms {
			if sym.Name != "" {
				m.Symbols[sym.Name] = sym.Value
			}
		}
	}

	return m, nil
}

func (m *MachOBinary) AddrToOffset(addr uint64) (uint64, bool) {
	for _, sec := range m.Sections {
		if addr >= sec.Addr && addr < sec.Addr+sec.Size {
			return sec.Offset + (addr - sec.Addr), true
		}
	}
	return 0, false
}

func (m *MachOBinary) ReadBytes(addr uint64, size int) []byte {
	off, ok := m.AddrToOffset(addr)
	if !ok {
		return nil
	}
	end := off + uint64(size)
	if end > uint64(len(m.RawData)) {
		return nil
	}
	out := make([]byte, size)
	copy(out, m.RawData[off:end])
	return out
}

func (m *MachOBinary) ReadUint32(addr uint64) uint32 {
	b := m.ReadBytes(addr, 4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func (m *MachOBinary) ReadUint64(addr uint64) uint64 {
	b := m.ReadBytes(addr, 8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

func (m *MachOBinary) ReadByteAt(addr uint64) byte {
	b := m.ReadBytes(addr, 1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (m *MachOBinary) FindSection(name string) *MachoSection {
	lower := strings.ToLower(name)
	for i := range m.Sections {
		if strings.Contains(strings.ToLower(m.Sections[i].Name), lower) {
			return &m.Sections[i]
		}
	}
	return nil
}

func (m *MachOBinary) FindSymbol(name string) (uint64, bool) {
	if v, ok := m.Symbols[name]; ok {
		return v, true
	}
	prefixed := "_" + name
	if v, ok := m.Symbols[prefixed]; ok {
		return v, true
	}
	return 0, false
}

func (m *MachOBinary) IsInSection(addr uint64, names ...string) bool {
	for _, sec := range m.Sections {
		if addr >= sec.Addr && addr < sec.Addr+sec.Size {
			lower := strings.ToLower(sec.Name)
			for _, n := range names {
				if strings.Contains(lower, strings.ToLower(n)) {
					return true
				}
			}
		}
	}
	return false
}

func (m *MachOBinary) IsInText(addr uint64) bool {
	return addr >= m.TextStart && addr < m.TextEnd
}

func (m *MachOBinary) GetDataSections() []MachoSection {
	var result []MachoSection
	for _, sec := range m.Sections {
		seg := strings.ToLower(sec.Seg)
		if seg == "__data" || seg == "__data_const" {
			result = append(result, sec)
		}
	}
	return result
}

func (m *MachOBinary) IsDataSection(addr uint64) bool {
	targets := []string{"__data", "__data_const", "__bss", "__objc_data", "__objc_const"}
	for _, sec := range m.Sections {
		if addr >= sec.Addr && addr < sec.Addr+sec.Size {
			lower := strings.ToLower(sec.Name)
			for _, t := range targets {
				if lower == t {
					return true
				}
			}
			seg := strings.ToLower(sec.Seg)
			if seg == "__data" || seg == "__data_const" {
				return true
			}
		}
	}
	return false
}

func (m *MachOBinary) GetModInitFuncs() []uint64 {
	var result []uint64

	for i := range m.Sections {
		if m.Sections[i].Name == "__mod_init_func" && len(m.Sections[i].Data) >= 8 {
			count := len(m.Sections[i].Data) / 8
			for j := 0; j < count; j++ {
				ptr := binary.LittleEndian.Uint64(m.Sections[i].Data[j*8 : j*8+8])
				if ptr != 0 {
					result = append(result, ptr)
				}
			}
		}
		if m.Sections[i].Name == "__init_offsets" && len(m.Sections[i].Data) >= 4 {
			count := len(m.Sections[i].Data) / 4
			for j := 0; j < count; j++ {
				off := binary.LittleEndian.Uint32(m.Sections[i].Data[j*4 : j*4+4])
				if off != 0 {
					result = append(result, uint64(off))
				}
			}
		}
	}

	return result
}

func (m *MachOBinary) WriteBytes(addr uint64, data []byte) {
	off, ok := m.AddrToOffset(addr)
	if !ok {
		return
	}
	end := off + uint64(len(data))
	if end > uint64(len(m.RawData)) {
		return
	}
	copy(m.RawData[off:], data)

	for i := range m.Sections {
		sec := &m.Sections[i]
		if addr >= sec.Addr && addr < sec.Addr+sec.Size {
			secOff := addr - sec.Addr
			avail := sec.Size - secOff
			n := uint64(len(data))
			if n > avail {
				n = avail
			}
			if sec.Data != nil && uint64(len(sec.Data)) >= secOff+n {
				copy(sec.Data[secOff:], data[:n])
			}
			break
		}
	}
}

func (m *MachOBinary) ScanForPattern(section string, pattern []byte, mask []byte) []uint64 {
	sec := m.FindSection(section)
	if sec == nil || len(sec.Data) == 0 || len(pattern) == 0 || len(pattern) != len(mask) {
		return nil
	}

	patLen := len(pattern)
	data := sec.Data
	var results []uint64

	for i := 0; i <= len(data)-patLen; i++ {
		match := true
		for j := 0; j < patLen; j++ {
			if (data[i+j] & mask[j]) != pattern[j] {
				match = false
				break
			}
		}
		if match {
			results = append(results, sec.Addr+uint64(i))
		}
	}
	return results
}

func (m *MachOBinary) decodeChainedPtr(val uint64) uint64 {
	if val == 0 {
		return 0
	}
	if val>>40 != 0 {
		stripped := val & 0xFFFFFFFF
		if stripped != 0 {
			return stripped
		}
	}
	return val
}

func (m *MachOBinary) DiscoverCFStrings() []CFStringRecord {
	var isaAddr uint64
	var isaFound bool

	candidates := []string{
		"___CFConstantStringClassReference",
		"__CFConstantStringClassReference",
		"_OBJC_CLASS_$___NSCFConstantString",
	}
	for _, name := range candidates {
		if v, ok := m.Symbols[name]; ok {
			isaAddr = v
			isaFound = true
			break
		}
	}

	cfSec := m.FindSection("__cfstring")
	if cfSec == nil {
		return nil
	}

	recordSize := uint64(32)
	count := cfSec.Size / recordSize
	var results []CFStringRecord

	for i := uint64(0); i < count; i++ {
		recordVA := cfSec.Addr + i*recordSize
		isa := m.ReadUint64(recordVA)
		flags := m.ReadUint64(recordVA + 8)
		cstrPtr := m.ReadUint64(recordVA + 16)
		length := m.ReadUint64(recordVA + 24)

		cstrPtr = m.decodeChainedPtr(cstrPtr)
		isa = m.decodeChainedPtr(isa)

		if isaFound {
			if isa != isaAddr && (isa&0xFFFFFFFF) != (isaAddr&0xFFFFFFFF) {
				continue
			}
		}
		if cstrPtr == 0 || length == 0 || length > 0x100000 {
			continue
		}
		valid := false
		for _, sec := range m.Sections {
			if cstrPtr >= sec.Addr && cstrPtr < sec.Addr+sec.Size {
				valid = true
				break
			}
		}
		if !valid {
			continue
		}

		unicode := (flags & 0x10) != 0
		cellWidth := 1
		if unicode {
			cellWidth = 2
		}
		byteLen := int(length) * cellWidth

		inData := m.IsInSection(cstrPtr, "__data", "__data_const", "__bss")

		results = append(results, CFStringRecord{
			RecordVA:  recordVA,
			CStrVA:    cstrPtr,
			Length:    length,
			ByteLen:  byteLen,
			InData:   inData,
			Unicode:  unicode,
			CellWidth: cellWidth,
		})
	}

	return results
}

func (m *MachOBinary) GetFunctions() []FuncRange {
	type entry struct {
		addr uint64
		name string
	}
	var entries []entry

	if m.File.Symtab != nil {
		for _, sym := range m.File.Symtab.Syms {
			if sym.Type&0x0e == 0x0e && sym.Value >= m.TextStart && sym.Value < m.TextEnd {
				entries = append(entries, entry{addr: sym.Value, name: sym.Name})
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].addr < entries[j].addr })

	var deduped []entry
	for i, e := range entries {
		if i == 0 || e.addr != entries[i-1].addr {
			deduped = append(deduped, e)
		}
	}
	entries = deduped

	known := make(map[uint64]bool)
	for _, e := range entries {
		known[e.addr] = true
	}

	modInits := m.GetModInitFuncs()
	for _, addr := range modInits {
		if addr >= m.TextStart && addr < m.TextEnd && !known[addr] {
			entries = append(entries, entry{
				addr: addr,
				name: fmt.Sprintf("mod_init_%X", addr),
			})
			known[addr] = true
		}
	}

	textSec := m.FindSection("__text")
	if textSec != nil && len(textSec.Data) >= 4 {
		for off := 0; off+3 < len(textSec.Data); off += 4 {
			insn := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
			isPrologue := false
			if insn&0xFFC003FF == 0xA9807BFD {
				isPrologue = true
			}
			if insn&0xFFE003FF == 0xA9A07BFD {
				isPrologue = true
			}
			if !isPrologue && off+7 < len(textSec.Data) {
				next := binary.LittleEndian.Uint32(textSec.Data[off+4 : off+8])
				if insn == 0xD503237F && next&0xFFC003FF == 0xA9807BFD {
					isPrologue = true
				}
				if insn == 0xD503237F && next&0xFFE003FF == 0xA9A07BFD {
					isPrologue = true
				}
			}
			if isPrologue {
				addr := textSec.Addr + uint64(off)
				if !known[addr] {
					entries = append(entries, entry{
						addr: addr,
						name: fmt.Sprintf("sub_%X", addr),
					})
					known[addr] = true
				}
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].addr < entries[j].addr })

	deduped = nil
	for i, e := range entries {
		if i == 0 || e.addr != entries[i-1].addr {
			deduped = append(deduped, e)
		}
	}
	entries = deduped

	funcs := make([]FuncRange, len(entries))
	for i, e := range entries {
		end := m.TextEnd
		if i+1 < len(entries) {
			end = entries[i+1].addr
		}
		funcs[i] = FuncRange{
			Start: e.addr,
			End:   end,
			Name:  e.name,
		}
	}

	return funcs
}

func (m *MachOBinary) ReadCString(addr uint64, maxLen int) string {
	off, ok := m.AddrToOffset(addr)
	if !ok {
		return ""
	}

	end := off + uint64(maxLen)
	if end > uint64(len(m.RawData)) {
		end = uint64(len(m.RawData))
	}

	data := m.RawData[off:end]
	for i, b := range data {
		if b == 0 {
			return string(data[:i])
		}
	}
	return string(data)
}

func (m *MachOBinary) WritePatch(offset uint64, data []byte) {
	if offset+uint64(len(data)) > uint64(len(m.RawData)) {
		return
	}
	copy(m.RawData[offset:], data)
}

func (m *MachOBinary) Save(outputPath string) error {
	return os.WriteFile(outputPath, m.RawData, 0755)
}
