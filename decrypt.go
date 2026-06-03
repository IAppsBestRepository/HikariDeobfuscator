package main

import (
	"encoding/binary"
	"math"
	"sort"
	"unicode/utf16"
	"unicode/utf8"
)

type EncryptedRegion struct {
	Addr   uint64
	Size   int
	FuncVA uint64
}

type StringDecryptor struct {
	Binary   *MachOBinary
	EncBytes map[uint64]bool
}

func AsciiScore(b byte) int {
	if b >= 0x20 && b <= 0x7E {
		return 0
	}
	if b == 0x00 {
		return 1
	}
	if b >= 0x80 && b <= 0xBF || b >= 0xC0 && b <= 0xD9 {
		return 2
	}
	return 3
}

func IsLikelyEncrypted(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	allZero := true
	first := data[0]
	allSame := true
	for _, b := range data {
		if b != 0 {
			allZero = false
		}
		if b != first {
			allSame = false
		}
	}
	if allZero || allSame {
		return false
	}
	if utf8.Valid(data) {
		printable := 0
		for _, b := range data {
			if b >= 0x20 && b <= 0x7E {
				printable++
			}
		}
		if printable*100/len(data) > 80 {
			return false
		}
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	entropy := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy > 3.5
}

func DiscoverEncryptedRegions(m *MachOBinary) []EncryptedRegion {
	type rawRef struct {
		addr   uint64
		funcVA uint64
	}

	isDataSection := func(addr uint64) bool {
		return m.IsInSection(addr, "__data", "__data_const", "__bss")
	}

	funcs := m.GetFunctions()
	var refs []rawRef

	for _, f := range funcs {
		insns := WalkInstructions(m, f.Start, f.End)
		for i := 0; i < len(insns)-1; i++ {
			if insns[i].Mnemonic != "ADRP" {
				continue
			}
			adrpReg := insns[i].Op0Reg
			adrpImm := uint64(insns[i].Op1Imm)

			for j := i + 1; j < len(insns) && j <= i+10; j++ {
				mn := insns[j].Mnemonic
				if mn == "ADRP" && insns[j].Op0Reg == adrpReg {
					break
				}
				if mn != "ADD" {
					continue
				}
				if insns[j].Op1Reg != adrpReg {
					continue
				}
				target := adrpImm + uint64(insns[j].Op2Imm)
				if isDataSection(target) {
					refs = append(refs, rawRef{addr: target, funcVA: f.Start})
				}
				break
			}
		}
	}

	if len(refs) == 0 {
		return nil
	}

	sort.Slice(refs, func(i, j int) bool { return refs[i].addr < refs[j].addr })

	type regionBuilder struct {
		start  uint64
		end    uint64
		funcVA uint64
	}

	const mergeGap = 256
	var groups []regionBuilder
	cur := regionBuilder{start: refs[0].addr, end: refs[0].addr + 1, funcVA: refs[0].funcVA}
	for i := 1; i < len(refs); i++ {
		if refs[i].addr <= cur.end+mergeGap {
			if refs[i].addr+1 > cur.end {
				cur.end = refs[i].addr + 1
			}
		} else {
			groups = append(groups, cur)
			cur = regionBuilder{start: refs[i].addr, end: refs[i].addr + 1, funcVA: refs[i].funcVA}
		}
	}
	groups = append(groups, cur)

	var regions []EncryptedRegion
	for _, g := range groups {
		size := int(g.end - g.start)
		if size < 4 {
			size = 4
		}
		checkSize := size
		if checkSize > 4096 {
			checkSize = 4096
		}
		data := m.ReadBytes(g.start, checkSize)
		if data == nil {
			continue
		}
		if !IsLikelyEncrypted(data) {
			continue
		}
		regions = append(regions, EncryptedRegion{
			Addr:   g.start,
			Size:   size,
			FuncVA: g.funcVA,
		})
	}

	return regions
}

func expandEncryptedRegion(m *MachOBinary, encBytes map[uint64]bool) {
	if len(encBytes) == 0 {
		return
	}

	sorted := make([]uint64, 0, len(encBytes))
	for addr := range encBytes {
		sorted = append(sorted, addr)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	type span struct {
		lo, hi uint64
	}
	var spans []span
	cur := span{lo: sorted[0], hi: sorted[0] + 1}
	for i := 1; i < len(sorted); i++ {
		if sorted[i] <= cur.hi+256 {
			if sorted[i]+1 > cur.hi {
				cur.hi = sorted[i] + 1
			}
		} else {
			spans = append(spans, cur)
			cur = span{lo: sorted[i], hi: sorted[i] + 1}
		}
	}
	spans = append(spans, cur)

	for _, sp := range spans {
		count := uint64(0)
		for addr := sp.lo; addr < sp.hi; addr++ {
			if encBytes[addr] {
				count++
			}
		}
		size := sp.hi - sp.lo
		if size < 32 || count < 8 {
			continue
		}
		density := float64(count) / float64(size)
		if density < 0.3 {
			continue
		}
		for addr := sp.lo; addr < sp.hi; addr++ {
			if !encBytes[addr] {
				b := m.ReadByteAt(addr)
				if b != 0 {
					encBytes[addr] = true
				}
			}
		}
	}
}

func discoverCtorEncryptedAddrs(m *MachOBinary, ctorFuncs []FuncRange) map[uint64]bool {
	result := make(map[uint64]bool)

	isData := func(addr uint64) bool {
		return m.IsInSection(addr, "__data", "__data_const", "__bss", "__common")
	}

	for _, f := range ctorFuncs {
		insns := WalkInstructions(m, f.Start, f.End)
		type pageReg struct {
			page uint64
			set  bool
		}
		pages := make(map[int]pageReg)
		addrs := make(map[int]uint64)

		for _, insn := range insns {
			d := insn.Op0Reg
			switch insn.Mnemonic {
			case "ADRP":
				if insn.Op0Type == OpReg && d >= 0 && d <= 30 {
					pages[d] = pageReg{page: uint64(insn.Op1Imm), set: true}
					delete(addrs, d)
				}
			case "ADD":
				if insn.Op0Type == OpReg && insn.Op1Type == OpReg && insn.Op2Type == OpImm {
					if pg, ok := pages[insn.Op1Reg]; ok && pg.set {
						addr := pg.page + uint64(insn.Op2Imm)
						addrs[d] = addr
					}
				}
			case "STRB", "STURB":
				if (insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost) && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					if base, ok := addrs[insn.Op1Reg]; ok {
						var addr uint64
						if insn.Op1Type == OpMemPost {
							addr = base
						} else {
							addr = base + uint64(insn.Op1Imm)
						}
						if isData(addr) {
							result[addr] = true
						}
						if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
							addrs[insn.Op1Reg] = base + uint64(insn.Op1Imm)
						}
					}
				} else if insn.Op1Type == OpMemReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					if base, ok := addrs[insn.Op1Reg]; ok {
						idxReg := int(insn.Op1Imm)
						if idxReg >= 0 && idxReg <= 30 {
							if offset, ok2 := addrs[idxReg]; ok2 {
								addr := base + offset
								if isData(addr) {
									result[addr] = true
								}
							}
						}
					}
				}
			}
		}
	}

	return result
}

func DecryptStrings(m *MachOBinary) ([]DecryptedString, map[uint64]byte) {
	records := m.DiscoverCFStrings()

	encBytes := make(map[uint64]bool)
	for _, rec := range records {
		if rec.InData {
			for i := 0; i < rec.ByteLen; i++ {
				encBytes[rec.CStrVA+uint64(i)] = true
			}
		}
	}

	if len(encBytes) > 0 {
		expandEncryptedRegion(m, encBytes)
	}

	codeRegions := DiscoverEncryptedRegions(m)
	for _, reg := range codeRegions {
		for i := 0; i < reg.Size; i++ {
			encBytes[reg.Addr+uint64(i)] = true
		}
	}

	funcs := m.GetFunctions()
	funcMap := make(map[uint64]FuncRange)
	for _, f := range funcs {
		funcMap[f.Start] = f
	}

	ctors := DetectMode1Ctors(m)
	var ctorFuncs []FuncRange
	for _, ctorVA := range ctors {
		f, ok := funcMap[ctorVA]
		if !ok {
			for _, fn := range funcs {
				if ctorVA >= fn.Start && ctorVA < fn.End {
					f = fn
					ok = true
					break
				}
			}
		}
		if ok {
			ctorFuncs = append(ctorFuncs, f)
		}
	}

	ctorEncAddrs := discoverCtorEncryptedAddrs(m, ctorFuncs)
	for addr := range ctorEncAddrs {
		encBytes[addr] = true
	}

	sd := &StringDecryptor{Binary: m, EncBytes: encBytes}
	consumerMap := sd.FindConsumerFunctions(m)

	inDataEncrypted := 0
	for _, rec := range records {
		if rec.InData {
			inDataEncrypted++
		}
	}
	if inDataEncrypted > 0 && len(consumerMap) < inDataEncrypted {
		encPages := make(map[uint64]bool)
		for addr := range encBytes {
			encPages[addr&^0xFFF] = true
		}
		for _, f := range funcs {
			if _, already := consumerMap[f.Start]; already {
				continue
			}
			insns := WalkInstructions(m, f.Start, f.End)
			for _, insn := range insns {
				if insn.Mnemonic == "ADRP" && insn.Op0Type == OpReg {
					page := uint64(insn.Op1Imm)
					if encPages[page] {
						consumerMap[f.Start] = nil
						break
					}
				}
			}
		}
	}

	emu := NewEmulator(m, encBytes)

	for funcVA := range consumerMap {
		f, ok := funcMap[funcVA]
		if !ok {
			continue
		}
		insns := WalkInstructions(m, f.Start, f.End)
		emu.EmulateFunction(insns)
		emu.Reset()
	}

	for _, reg := range codeRegions {
		if _, already := consumerMap[reg.FuncVA]; already {
			continue
		}
		f, ok := funcMap[reg.FuncVA]
		if !ok {
			continue
		}
		insns := WalkInstructions(m, f.Start, f.End)
		emu.EmulateFunction(insns)
		emu.Reset()
	}

	for _, f := range ctorFuncs {
		insns := WalkInstructions(m, f.Start, f.End)
		emu.EmulateFunction(insns)
		emu.Reset()
	}

	plainMap := PickPlaintext(emu.Results, m)

	coveredByRegion := make(map[uint64]bool)
	for _, reg := range codeRegions {
		for i := 0; i < reg.Size; i++ {
			coveredByRegion[reg.Addr+uint64(i)] = true
		}
	}
	var extraAddrs []uint64
	for addr := range plainMap {
		if !coveredByRegion[addr] {
			extraAddrs = append(extraAddrs, addr)
		}
	}
	if len(extraAddrs) > 0 {
		sort.Slice(extraAddrs, func(i, j int) bool { return extraAddrs[i] < extraAddrs[j] })
		start := extraAddrs[0]
		end := extraAddrs[0] + 1
		for _, a := range extraAddrs[1:] {
			if a <= end+32 {
				if a+1 > end {
					end = a + 1
				}
			} else {
				codeRegions = append(codeRegions, EncryptedRegion{Addr: start, Size: int(end - start)})
				start = a
				end = a + 1
			}
		}
		codeRegions = append(codeRegions, EncryptedRegion{Addr: start, Size: int(end - start)})
	}

	result := BuildDecryptedStrings(records, codeRegions, plainMap, m)

	consumersByStr := make(map[uint64][]uint64)
	for funcVA, strAddrs := range consumerMap {
		for _, addr := range strAddrs {
			consumersByStr[addr] = append(consumersByStr[addr], funcVA)
		}
	}

	for i := range result {
		var consumers []uint64
		for j := 0; j < result[i].ByteLen; j++ {
			addr := result[i].CStrVA + uint64(j)
			for _, fva := range consumersByStr[addr] {
				consumers = append(consumers, fva)
			}
		}
		seen := make(map[uint64]bool)
		var unique []uint64
		for _, c := range consumers {
			if !seen[c] {
				seen[c] = true
				unique = append(unique, c)
			}
		}
		sort.Slice(unique, func(a, b int) bool { return unique[a] < unique[b] })
		result[i].Consumers = unique
	}

	return result, plainMap
}

func (d *StringDecryptor) FindConsumerFunctions(m *MachOBinary) map[uint64][]uint64 {
	encAddrs := make(map[uint64]bool)
	for addr := range d.EncBytes {
		encAddrs[addr] = true
	}
	if len(encAddrs) == 0 {
		return nil
	}

	type addrRange struct {
		lo, hi uint64
	}
	sorted := make([]uint64, 0, len(encAddrs))
	for a := range encAddrs {
		sorted = append(sorted, a)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var merged []addrRange
	cur := addrRange{lo: sorted[0], hi: sorted[0] + 1}
	for i := 1; i < len(sorted); i++ {
		if sorted[i] <= cur.hi {
			cur.hi = sorted[i] + 1
		} else {
			merged = append(merged, cur)
			cur = addrRange{lo: sorted[i], hi: sorted[i] + 1}
		}
	}
	merged = append(merged, cur)

	inEncRange := func(addr uint64) bool {
		lo, hi := 0, len(merged)-1
		for lo <= hi {
			mid := (lo + hi) / 2
			if addr < merged[mid].lo {
				hi = mid - 1
			} else if addr >= merged[mid].hi {
				lo = mid + 1
			} else {
				return true
			}
		}
		return false
	}

	result := make(map[uint64][]uint64)
	funcs := m.GetFunctions()

	for _, f := range funcs {
		insns := WalkInstructions(m, f.Start, f.End)
		for i := 0; i < len(insns)-1; i++ {
			if insns[i].Mnemonic != "ADRP" {
				continue
			}
			adrpReg := insns[i].Op0Reg
			adrpImm := uint64(insns[i].Op1Imm)

			for j := i + 1; j < len(insns) && j <= i+10; j++ {
				mn := insns[j].Mnemonic
				if mn == "ADRP" && insns[j].Op0Reg == adrpReg {
					break
				}
				if mn != "ADD" {
					continue
				}
				if insns[j].Op1Reg != adrpReg {
					continue
				}
				target := adrpImm + uint64(insns[j].Op2Imm)
				if inEncRange(target) {
					found := false
					for _, existing := range result[f.Start] {
						if existing == target {
							found = true
							break
						}
					}
					if !found {
						result[f.Start] = append(result[f.Start], target)
					}
				}
				break
			}
		}
	}

	return result
}

func PickPlaintext(results map[uint64]map[byte]bool, m *MachOBinary) map[uint64]byte {
	plainMap := make(map[uint64]byte)

	type ambiguous struct {
		addr  uint64
		cands []byte
	}
	var ambiguousCells []ambiguous

	for addr, candidates := range results {
		if len(candidates) == 0 {
			continue
		}

		encByte := m.ReadByteAt(addr)

		var nonIdentity []byte
		for c := range candidates {
			if c != encByte {
				nonIdentity = append(nonIdentity, c)
			}
		}

		cands := nonIdentity
		if len(cands) == 0 {
			cands = make([]byte, 0, len(candidates))
			for c := range candidates {
				cands = append(cands, c)
			}
		}

		if len(cands) == 1 {
			plainMap[addr] = cands[0]
			continue
		}

		sort.Slice(cands, func(i, j int) bool {
			si, sj := AsciiScore(cands[i]), AsciiScore(cands[j])
			if si != sj {
				return si < sj
			}
			return cands[i] < cands[j]
		})
		plainMap[addr] = cands[0]
		ambiguousCells = append(ambiguousCells, ambiguous{addr: addr, cands: cands})
	}

	for _, ac := range ambiguousCells {
		var bestByte byte
		bestRun := -1
		bestScore := 999

		for _, v := range ac.cands {
			run := printableRunWithContext(ac.addr, v, plainMap)
			sc := AsciiScore(v)
			if run > bestRun || (run == bestRun && sc < bestScore) {
				bestRun = run
				bestScore = sc
				bestByte = v
			}
		}
		plainMap[ac.addr] = bestByte
	}

	return plainMap
}

func printableRunWithContext(cell uint64, value byte, plainMap map[uint64]byte) int {
	isPrintable := func(b byte) bool {
		return b >= 0x20 && b <= 0x7E
	}

	run := 0
	if isPrintable(value) {
		run = 1
	} else if value != 0x00 {
		return 0
	}

	a := cell - 1
	for steps := 0; steps < 8; steps++ {
		if b, ok := plainMap[a]; ok && isPrintable(b) {
			run++
			a--
		} else {
			break
		}
	}

	a = cell + 1
	for steps := 0; steps < 8; steps++ {
		if b, ok := plainMap[a]; ok && isPrintable(b) {
			run++
			a++
		} else {
			break
		}
	}

	return run
}

func BuildDecryptedStrings(records []CFStringRecord, codeRegions []EncryptedRegion, plainMap map[uint64]byte, m *MachOBinary) []DecryptedString {
	var result []DecryptedString

	for _, rec := range records {
		ds := DecryptedString{
			RecordVA: rec.RecordVA,
			CStrVA:   rec.CStrVA,
			ByteLen:  rec.ByteLen,
		}

		if !rec.InData {
			raw := m.ReadBytes(rec.CStrVA, rec.ByteLen)
			if raw == nil {
				raw = make([]byte, rec.ByteLen)
			}
			if rec.Unicode {
				ds.Encoding = "utf-16-le"
				ds.Plaintext = decodeUTF16LE(raw)
			} else {
				ds.Encoding = "utf-8"
				ds.Plaintext = decodeUTF8(raw)
			}
			ds.MissingBytes = 0
			result = append(result, ds)
			continue
		}

		buf := make([]byte, rec.ByteLen)
		missing := 0
		for i := 0; i < rec.ByteLen; i++ {
			addr := rec.CStrVA + uint64(i)
			if b, ok := plainMap[addr]; ok {
				buf[i] = b
			} else {
				buf[i] = m.ReadByteAt(addr)
				missing++
			}
		}

		if rec.Unicode {
			ds.Encoding = "utf-16-le"
			ds.Plaintext = decodeUTF16LE(buf)
		} else {
			ds.Encoding = "utf-8"
			ds.Plaintext = decodeUTF8(buf)
		}
		ds.MissingBytes = missing
		result = append(result, ds)
	}

	cfstrAddrs := make(map[uint64]bool)
	for _, rec := range records {
		cfstrAddrs[rec.CStrVA] = true
	}

	for _, reg := range codeRegions {
		if cfstrAddrs[reg.Addr] {
			continue
		}
		hasDecrypted := false
		for i := 0; i < reg.Size; i++ {
			if _, ok := plainMap[reg.Addr+uint64(i)]; ok {
				hasDecrypted = true
				break
			}
		}
		if !hasDecrypted {
			continue
		}

		buf := make([]byte, reg.Size)
		missing := 0
		for i := 0; i < reg.Size; i++ {
			addr := reg.Addr + uint64(i)
			if b, ok := plainMap[addr]; ok {
				buf[i] = b
			} else {
				buf[i] = m.ReadByteAt(addr)
				missing++
			}
		}

		strings := extractCStrings(buf)
		for _, s := range strings {
			if len(s.data) == 0 {
				continue
			}
			ds := DecryptedString{
				RecordVA:     0,
				CStrVA:       reg.Addr + uint64(s.offset),
				ByteLen:      len(s.data),
				Encoding:     "utf-8",
				Plaintext:    decodeUTF8(s.data),
				MissingBytes: 0,
			}
			countMissing := 0
			for i := 0; i < len(s.data); i++ {
				addr := reg.Addr + uint64(s.offset) + uint64(i)
				if _, ok := plainMap[addr]; !ok {
					countMissing++
				}
			}
			ds.MissingBytes = countMissing
			result = append(result, ds)
		}
	}

	return result
}

type cstringSpan struct {
	offset int
	data   []byte
}

func extractCStrings(buf []byte) []cstringSpan {
	var spans []cstringSpan
	start := -1
	for i, b := range buf {
		if b == 0 {
			if start >= 0 && i-start >= 1 {
				spans = append(spans, cstringSpan{offset: start, data: buf[start:i]})
			}
			start = -1
		} else {
			if start < 0 {
				start = i
			}
		}
	}
	if start >= 0 && len(buf)-start >= 1 {
		spans = append(spans, cstringSpan{offset: start, data: buf[start:]})
	}
	return spans
}

func decodeUTF16LE(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	n := len(data) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(data[i*2 : i*2+2])
	}
	runes := utf16.Decode(u16)
	return string(runes)
}

func decodeUTF8(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var runes []rune
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		runes = append(runes, r)
		data = data[size:]
	}
	return string(runes)
}

func DetectMode1Ctors(m *MachOBinary) []uint64 {
	var ptrs []uint64

	modInitSec := m.FindSection("mod_init_func")
	if modInitSec != nil && len(modInitSec.Data) >= 8 {
		count := len(modInitSec.Data) / 8
		for i := 0; i < count; i++ {
			ptr := binary.LittleEndian.Uint64(modInitSec.Data[i*8 : i*8+8])
			if ptr != 0 {
				ptrs = append(ptrs, ptr)
			}
		}
	}

	initOffSec := m.FindSection("init_offsets")
	if initOffSec != nil && len(initOffSec.Data) >= 4 {
		count := len(initOffSec.Data) / 4
		for i := 0; i < count; i++ {
			off := binary.LittleEndian.Uint32(initOffSec.Data[i*4 : i*4+4])
			if off != 0 {
				ptrs = append(ptrs, uint64(off))
			}
		}
	}

	if len(ptrs) == 0 {
		return nil
	}

	funcs := m.GetFunctions()
	var ctors []uint64

	for _, ptr := range ptrs {
		var found bool
		var f FuncRange
		for _, fn := range funcs {
			if ptr >= fn.Start && ptr < fn.End {
				f = fn
				found = true
				break
			}
		}
		if !found {
			continue
		}

		insns := WalkInstructions(m, f.Start, f.End)
		strbCount := 0
		for _, insn := range insns {
			switch insn.Mnemonic {
			case "STRB", "STURB", "STRH", "STURH", "STR", "STUR":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost || insn.Op1Type == OpPCRel || insn.Op1Type == OpMemReg {
					strbCount++
				} else if insn.Op1Reg != 0 || insn.Op1Imm != 0 {
					strbCount++
				}
			}
		}

		if strbCount >= 10 {
			ctors = append(ctors, ptr)
		}
	}

	return ctors
}
