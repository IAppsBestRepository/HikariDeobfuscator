package main

import (
	"encoding/binary"
	"sort"
	"strings"
	"time"
)

func computeInDegree(bbs []BasicBlock) map[uint64]int {
	deg := make(map[uint64]int, len(bbs))
	for i := range bbs {
		deg[bbs[i].Start] += 0
		for _, p := range bbs[i].Preds {
			_ = p
			deg[bbs[i].Start]++
		}
	}
	return deg
}

func hubBlockSize(bb BasicBlock) int {
	n := int((bb.End - bb.Start) / 4)
	if n < 0 {
		return 0
	}
	return n
}

func findHub(bbs []BasicBlock) (uint64, int) {
	deg := computeInDegree(bbs)
	var hubVA uint64
	maxDeg := 0
	for _, bb := range bbs {
		if hubBlockSize(bb) < 3 {
			continue
		}
		d := deg[bb.Start]
		if d > maxDeg {
			maxDeg = d
			hubVA = bb.Start
		}
	}
	return hubVA, maxDeg
}

func filterSplitBBNops(insns []Instruction) []Instruction {
	out := make([]Instruction, 0, len(insns))
	for _, ins := range insns {
		if ins.Mnemonic == "B" && ins.Op0Type == OpPCRel && uint64(ins.Op0Imm) == ins.Addr+4 {
			continue
		}
		out = append(out, ins)
	}
	return out
}

func DetectFlattenedFunctions(m *MachOBinary) []CFGRecovery {
	funcs := m.GetFunctions()
	var results []CFGRecovery
	for _, fn := range funcs {
		if fn.End-fn.Start > 0x80000 {
			continue
		}
		insns := WalkInstructions(m, fn.Start, fn.End)
		if len(insns) < 8 {
			continue
		}
		insns = filterSplitBBNops(insns)
		if len(insns) < 20 {
			continue
		}
		bbs := FindBasicBlocks(insns)
		if len(bbs) < 8 || len(bbs) > 2000 {
			continue
		}
		_, maxDeg := findHub(bbs)
		if maxDeg < 8 {
			continue
		}
		deadline := time.Now().Add(5 * time.Second)
		rec := recoverCFGWithDeadline(m, fn.Start, insns, bbs, deadline)
		if rec != nil {
			results = append(results, *rec)
		}
	}
	return results
}

func findStateLoad(insns []Instruction, start, end uint64) (int, int) {
	for _, insn := range insns {
		if insn.Addr < start || insn.Addr >= end {
			continue
		}
		if insn.Mnemonic != "LDR" && insn.Mnemonic != "LDUR" {
			continue
		}
		if insn.Op0Type != OpReg {
			continue
		}
		reg := insn.Op0Reg
		if reg > 30 {
			continue
		}
		if insn.Op1Type != OpMem {
			continue
		}
		base := insn.Op1Reg
		if base != 29 && base != 31 {
			continue
		}
		offset := int(insn.Op1Imm)
		return reg, offset
	}
	return -1, 0
}

func hasCmpForReg(insns []Instruction, start, end uint64, reg int) bool {
	for _, insn := range insns {
		if insn.Addr < start || insn.Addr >= end {
			continue
		}
		if insn.Mnemonic != "CMP" {
			continue
		}
		if insn.Op0Type == OpReg && insn.Op0Reg == reg {
			return true
		}
	}
	return false
}

func findStateVariable(insns []Instruction, bbs []BasicBlock, hubVA, hubEnd uint64) (int, int) {
	reg, offset := findStateLoad(insns, hubVA, hubEnd)
	if reg < 0 {
		return -1, 0
	}
	if hasCmpForReg(insns, hubVA, hubEnd, reg) {
		return reg, offset
	}
	for _, bb := range bbs {
		if bb.Start == hubVA {
			continue
		}
		isPredOfHub := false
		for _, s := range bb.Succs {
			if s == hubVA {
				isPredOfHub = true
				break
			}
		}
		if isPredOfHub {
			continue
		}
		if hasCmpForReg(insns, bb.Start, bb.End, reg) {
			return reg, offset
		}
	}
	return -1, 0
}

func blockHasIndirectBranch(insns []Instruction, start, end uint64) bool {
	for _, ins := range insns {
		if ins.Addr < start || ins.Addr >= end {
			continue
		}
		if ins.Mnemonic == "BR" {
			return true
		}
	}
	return false
}

func walkDispatcher(insns []Instruction, bbs []BasicBlock, hubVA uint64, stateReg int) map[uint32]uint64 {
	cases := make(map[uint32]uint64)
	bbMap := make(map[uint64]*BasicBlock, len(bbs))
	for i := range bbs {
		bbMap[bbs[i].Start] = &bbs[i]
	}

	insnIndex := make(map[uint64]int, len(insns))
	for i, ins := range insns {
		insnIndex[ins.Addr] = i
	}

	var worklist []uint64
	worklist = append(worklist, hubVA)
	visited := make(map[uint64]bool)
	iterations := 0

	for len(worklist) > 0 {
		if iterations >= 500 {
			break
		}
		iterations++

		cur := worklist[len(worklist)-1]
		worklist = worklist[:len(worklist)-1]
		if visited[cur] {
			continue
		}
		visited[cur] = true

		bb := bbMap[cur]
		if bb == nil {
			continue
		}

		var blockInsns []Instruction
		startIdx, ok := insnIndex[bb.Start]
		if ok {
			for j := startIdx; j < len(insns) && insns[j].Addr < bb.End; j++ {
				blockInsns = append(blockInsns, insns[j])
			}
		}

		var pendingImm uint32
		havePendingImm := false
		var pendingMovReg int = -1

		for _, insn := range blockInsns {
			if (insn.Mnemonic == "MOV" || insn.Mnemonic == "MOVZ") && insn.Op0Type == OpReg && insn.Op1Type == OpImm {
				pendingImm = uint32(insn.Op1Imm)
				havePendingImm = true
				pendingMovReg = insn.Op0Reg
				continue
			}

			if insn.Mnemonic == "CMP" && insn.Op0Type == OpReg && insn.Op0Reg == stateReg && insn.Op1Type == OpImm {
				pendingImm = uint32(insn.Op1Imm)
				havePendingImm = true
				pendingMovReg = -1
				continue
			}

			if insn.Mnemonic == "CMP" && insn.Op0Type == OpReg && insn.Op0Reg == stateReg && insn.Op1Type == OpReg && havePendingImm && pendingMovReg == insn.Op1Reg {
				pendingMovReg = -1
				continue
			}

			if insn.Mnemonic == "SUB" && insn.Op0Type == OpReg && insn.Op0Reg == stateReg &&
				insn.Op1Type == OpReg && insn.Op1Reg == stateReg && insn.Op2Type == OpImm {
				continue
			}

			if !havePendingImm {
				continue
			}

			if strings.HasPrefix(insn.Mnemonic, "B.") {
				target, ok := BranchTarget(insn)
				if !ok {
					havePendingImm = false
					continue
				}
				if insn.Mnemonic == "B.EQ" {
					cases[pendingImm] = target
					ft := insn.Addr + 4
					if bbMap[ft] != nil && !visited[ft] {
						worklist = append(worklist, ft)
					}
				} else if insn.Mnemonic == "B.NE" {
					ft := insn.Addr + 4
					cases[pendingImm] = ft
					if !visited[target] {
						worklist = append(worklist, target)
					}
				}
				havePendingImm = false
				continue
			}

			if insn.Mnemonic == "B" {
				if target, ok := BranchTarget(insn); ok {
					if !visited[target] {
						worklist = append(worklist, target)
					}
				}
				havePendingImm = false
				continue
			}
		}

		for _, s := range bb.Succs {
			if !visited[s] {
				worklist = append(worklist, s)
			}
		}
	}
	return cases
}

func findNextStateWrites(insns []Instruction, bbs []BasicBlock, hubVA uint64, stateReg int, stateOffset int) map[uint64][]uint32 {
	writes := make(map[uint64][]uint32)

	insnIndex := make(map[uint64]int, len(insns))
	for i, ins := range insns {
		insnIndex[ins.Addr] = i
	}

	for _, bb := range bbs {
		if bb.Start == hubVA {
			continue
		}

		startIdx, ok := insnIndex[bb.Start]
		if !ok {
			continue
		}

		var blockInsns []Instruction
		for j := startIdx; j < len(insns) && insns[j].Addr < bb.End; j++ {
			blockInsns = append(blockInsns, insns[j])
		}

		for i := 0; i < len(blockInsns)-1; i++ {
			mov := blockInsns[i]
			if mov.Mnemonic != "MOV" && mov.Mnemonic != "MOVZ" && mov.Mnemonic != "MOVK" && mov.Mnemonic != "ORR" {
				continue
			}
			if mov.Op0Type != OpReg {
				continue
			}
			movReg := mov.Op0Reg

			if mov.Mnemonic == "ORR" {
				if mov.Op1Type == OpReg && mov.Op1Reg == 32 && mov.Op2Type == OpImm {
				} else {
					continue
				}
			}

			var immVal int64
			if mov.Mnemonic == "ORR" {
				immVal = mov.Op2Imm
			} else {
				if mov.Op1Type != OpImm {
					continue
				}
				immVal = mov.Op1Imm
			}

			for j := i + 1; j < len(blockInsns) && j <= i+4; j++ {
				str := blockInsns[j]
				if str.Mnemonic != "STR" && str.Mnemonic != "STUR" {
					continue
				}
				if str.Op0Type != OpReg || str.Op0Reg != movReg {
					continue
				}
				if str.Op1Type != OpMem {
					continue
				}
				if str.Op1Reg != 29 && str.Op1Reg != 31 {
					continue
				}
				if int(str.Op1Imm) == stateOffset {
					writes[bb.Start] = append(writes[bb.Start], uint32(immVal))
					break
				}
			}
		}
	}
	return writes
}

func RecoverCFG(m *MachOBinary, funcVA uint64, insns []Instruction, bbs []BasicBlock) *CFGRecovery {
	return recoverCFGWithDeadline(m, funcVA, insns, bbs, time.Now().Add(5*time.Second))
}

func recoverCFGWithDeadline(m *MachOBinary, funcVA uint64, insns []Instruction, bbs []BasicBlock, deadline time.Time) *CFGRecovery {
	if time.Now().After(deadline) {
		return nil
	}

	hubVA, _ := findHub(bbs)
	if hubVA == 0 {
		return nil
	}

	var hubEnd uint64
	for _, bb := range bbs {
		if bb.Start == hubVA {
			hubEnd = bb.End
			break
		}
	}

	if blockHasIndirectBranch(insns, hubVA, hubEnd) {
		return nil
	}

	stateReg, stateOffset := findStateVariable(insns, bbs, hubVA, hubEnd)
	if stateReg < 0 {
		var hubBB *BasicBlock
		for i := range bbs {
			if bbs[i].Start == hubVA {
				hubBB = &bbs[i]
				break
			}
		}
		if hubBB != nil {
			for _, s := range hubBB.Succs {
				for i := range bbs {
					if bbs[i].Start != s {
						continue
					}
					r, off := findStateLoad(insns, bbs[i].Start, bbs[i].End)
					if r >= 0 && hasCmpForReg(insns, bbs[i].Start, bbs[i].End, r) {
						stateReg = r
						stateOffset = off
						hubVA = bbs[i].Start
						hubEnd = bbs[i].End
						break
					}
				}
				if stateReg >= 0 {
					break
				}
			}
		}
	}

	if stateReg < 0 {
		return nil
	}

	if time.Now().After(deadline) {
		return nil
	}

	cases := walkDispatcher(insns, bbs, hubVA, stateReg)

	if len(cases) < 3 {
		return nil
	}

	if time.Now().After(deadline) {
		return nil
	}

	stateWrites := findNextStateWrites(insns, bbs, hubVA, stateReg, stateOffset)

	reverseCases := make(map[uint64]uint32, len(cases))
	for state, target := range cases {
		reverseCases[target] = state
	}

	var edges [][2]uint64
	var unresolved []uint32
	for bbStart, nextStates := range stateWrites {
		for _, ns := range nextStates {
			if target, ok := cases[ns]; ok {
				edges = append(edges, [2]uint64{bbStart, target})
			} else {
				unresolved = append(unresolved, ns)
			}
		}
	}

	sort.Slice(edges, func(i, j int) bool {
		if edges[i][0] != edges[j][0] {
			return edges[i][0] < edges[j][0]
		}
		return edges[i][1] < edges[j][1]
	})

	sort.Slice(unresolved, func(i, j int) bool {
		return unresolved[i] < unresolved[j]
	})

	return &CFGRecovery{
		FuncVA:      funcVA,
		HubVA:       hubVA,
		StateOffset: stateOffset,
		Cases:       cases,
		Edges:       edges,
		Unresolved:  unresolved,
	}
}

func DetectBCFGates(m *MachOBinary) []BCFGate {
	var gates []BCFGate

	var predAddrs []uint64
	predGlobals := make(map[string]uint64)

	for name, addr := range m.Symbols {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "bcfopfunc") || strings.Contains(lower, "hikaribcfopaquepredicate") {
			predAddrs = append(predAddrs, addr)
		}
		if strings.HasPrefix(name, "_LHSGV") || strings.HasPrefix(name, "_RHSGV") ||
			strings.HasPrefix(name, "LHSGV") || strings.HasPrefix(name, "RHSGV") {
			predGlobals[name] = addr
		}
	}

	sort.Slice(predAddrs, func(i, j int) bool { return predAddrs[i] < predAddrs[j] })

	if len(predAddrs) > 0 {
		gates = append(gates, scanForPredicateCalls(m, predAddrs)...)
	}

	if len(predGlobals) > 0 {
		gates = append(gates, scanForInlinePredicates(m, predGlobals)...)
	}

	gates = append(gates, scanForStructuralBCF(m)...)

	sort.Slice(gates, func(i, j int) bool { return gates[i].GateVA < gates[j].GateVA })
	seen := make(map[uint64]bool)
	var deduped []BCFGate
	for _, g := range gates {
		if !seen[g.GateVA] {
			seen[g.GateVA] = true
			deduped = append(deduped, g)
		}
	}
	return deduped
}

func scanForStructuralBCF(m *MachOBinary) []BCFGate {
	var gates []BCFGate
	funcs := m.GetFunctions()
	dataSections := []string{"__data", "__bss", "__common"}

	for _, fn := range funcs {
		if fn.End-fn.Start > 0x40000 || fn.End-fn.Start < 64 {
			continue
		}
		insns := WalkInstructions(m, fn.Start, fn.End)
		if len(insns) < 10 {
			continue
		}

		for i := 0; i < len(insns)-6; i++ {
			ins := insns[i]
			if ins.Mnemonic != "LDR" || ins.Op1Type != OpMem {
				continue
			}
			dstReg1 := ins.Op0Reg
			baseReg1 := ins.Op1Reg

			j := i + 1
			for j < len(insns) && j <= i+3 {
				if insns[j].Mnemonic == "LDR" && insns[j].Op1Type == OpMem {
					break
				}
				j++
			}
			if j > i+3 || j >= len(insns) {
				continue
			}
			dstReg2 := insns[j].Op0Reg
			if dstReg1 == dstReg2 {
				continue
			}

			hasArith := false
			for k := j + 1; k < len(insns) && k <= j+8; k++ {
				mn := insns[k].Mnemonic
				if mn == "EOR" || mn == "AND" || mn == "ORR" || mn == "ADD" || mn == "SUB" || mn == "MUL" {
					hasArith = true
				}
				if IsConditionalBranch(mn) && hasArith {
					branchTarget, ok := BranchTarget(insns[k])
					if !ok {
						break
					}
					loadAddr1 := uint64(0)
					if baseReg1 >= 0 && baseReg1 <= 30 {
						for p := i - 1; p >= 0 && p >= i-4; p-- {
							if insns[p].Mnemonic == "ADRP" && insns[p].Op0Reg == baseReg1 {
								page := uint64(insns[p].Op1Imm)
								loadAddr1 = page + uint64(ins.Op1Imm)
								break
							}
						}
					}
					isDataLoad := loadAddr1 != 0 && m.IsInSection(loadAddr1, dataSections...)
					if !isDataLoad {
						break
					}

					fallthrough_ := insns[k].Addr + 4
					gates = append(gates, BCFGate{
						GateVA:     insns[k].Addr,
						LiveArmVA:  fallthrough_,
						DeadArmVA:  branchTarget,
						Confidence: 0.60,
					})
					break
				}
			}
		}
	}
	return gates
}

func scanForPredicateCalls(m *MachOBinary, predAddrs []uint64) []BCFGate {
	predSet := make(map[uint64]bool, len(predAddrs))
	for _, a := range predAddrs {
		predSet[a] = true
	}

	var gates []BCFGate
	funcs := m.GetFunctions()
	for _, fn := range funcs {
		if predSet[fn.Start] {
			continue
		}
		insns := WalkInstructions(m, fn.Start, fn.End)
		for i, insn := range insns {
			if insn.Mnemonic != "BL" {
				continue
			}
			target, ok := BranchTarget(insn)
			if !ok || !predSet[target] {
				continue
			}
			if i+1 >= len(insns) {
				continue
			}
			next := insns[i+1]
			if next.Mnemonic != "CBZ" && next.Mnemonic != "CBNZ" {
				continue
			}
			if next.Op0Type != OpReg || next.Op0Reg != 0 {
				continue
			}
			branchTarget, ok := BranchTarget(next)
			if !ok {
				continue
			}
			fallthrough_ := next.Addr + 4

			var liveArm, deadArm uint64
			if next.Mnemonic == "CBZ" {
				liveArm = fallthrough_
				deadArm = branchTarget
			} else {
				liveArm = branchTarget
				deadArm = fallthrough_
			}

			gates = append(gates, BCFGate{
				GateVA:     next.Addr,
				LiveArmVA:  liveArm,
				DeadArmVA:  deadArm,
				Confidence: 0.85,
			})
		}
	}
	return gates
}

func scanForInlinePredicates(m *MachOBinary, predGlobals map[string]uint64) []BCFGate {
	globalAddrs := make(map[uint64]bool, len(predGlobals))
	for _, addr := range predGlobals {
		globalAddrs[addr] = true
	}

	var gates []BCFGate
	funcs := m.GetFunctions()
	for _, fn := range funcs {
		insns := WalkInstructions(m, fn.Start, fn.End)
		bbs := FindBasicBlocks(insns)
		for _, bb := range bbs {
			var blockInsns []Instruction
			for _, insn := range insns {
				if insn.Addr >= bb.Start && insn.Addr < bb.End {
					blockInsns = append(blockInsns, insn)
				}
			}

			adrpCount := 0
			loadsPredGlobal := 0
			for i, insn := range blockInsns {
				if insn.Mnemonic != "ADRP" {
					continue
				}
				adrpCount++
				if i+1 >= len(blockInsns) {
					continue
				}
				ldr := blockInsns[i+1]
				if ldr.Mnemonic != "LDR" {
					continue
				}
				pageBase := uint64(insn.Op1Imm) & ^uint64(0xFFF)
				if insn.Op1Type == OpPCRel {
					pageBase = uint64(insn.Op1Imm)
				}
				var loadAddr uint64
				if ldr.Op1Type == OpMem {
					loadAddr = pageBase + uint64(ldr.Op1Imm)
				}
				if loadAddr != 0 && globalAddrs[loadAddr] {
					loadsPredGlobal++
				}
			}

			if loadsPredGlobal < 2 {
				continue
			}

			for _, insn := range blockInsns {
				if !IsConditionalBranch(insn.Mnemonic) {
					continue
				}
				branchTarget, ok := BranchTarget(insn)
				if !ok {
					continue
				}
				fallthrough_ := insn.Addr + 4

				gates = append(gates, BCFGate{
					GateVA:     insn.Addr,
					LiveArmVA:  fallthrough_,
					DeadArmVA:  branchTarget,
					Confidence: 0.70,
				})
			}
		}
	}
	return gates
}

func NeutralizeBCF(gate BCFGate) Patch {
	delta := int64(gate.LiveArmVA) - int64(gate.GateVA)
	imm26 := (delta / 4) & 0x3FFFFFF
	encoding := uint32(0b000101<<26) | uint32(imm26)

	patched := make([]byte, 4)
	binary.LittleEndian.PutUint32(patched, encoding)

	off := gate.GateVA

	return Patch{
		FileOffset: off,
		Original:   nil,
		Patched:    patched,
		Desc:       "BCF: replace conditional branch with unconditional B to live arm",
	}
}
