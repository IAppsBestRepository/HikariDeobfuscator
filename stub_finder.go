package main

func DetectGuardPattern(insns []Instruction) (guardAddr uint64, skipLabel uint64, stubStart int, found bool) {
	limit := len(insns)
	if limit > 15 {
		limit = 15
	}

	for i := 0; i < limit-2; i++ {
		if insns[i].Mnemonic != "ADRP" {
			continue
		}
		adrpReg := insns[i].Op0Reg
		adrpPage := uint64(insns[i].Op1Imm)

		for j := i + 1; j < i+3 && j < limit; j++ {
			mn := insns[j].Mnemonic
			var addr uint64
			var addrReg int
			matched := false

			if mn == "ADD" && insns[j].Op1Type == OpReg && insns[j].Op1Reg == adrpReg && insns[j].Op2Type == OpImm {
				addr = adrpPage + uint64(insns[j].Op2Imm)
				addrReg = insns[j].Op0Reg
				matched = true
			} else if mn == "LDR" && insns[j].Op1Type == OpMem && insns[j].Op1Reg == adrpReg {
				addr = adrpPage + uint64(insns[j].Op1Imm)
				addrReg = insns[j].Op0Reg
				matched = true
			}

			if !matched {
				continue
			}

			for k := j + 1; k < j+4 && k < limit; k++ {
				kmn := insns[k].Mnemonic

				isLoadGuard := false
				loadReg := -1

				if IsAtomicLoad(kmn) || kmn == "LDR" || kmn == "LDAR" {
					if insns[k].Op1Type == OpMem && insns[k].Op1Reg == addrReg {
						isLoadGuard = true
						loadReg = insns[k].Op0Reg
					}
				}

				if !isLoadGuard {
					continue
				}

				for b := k + 1; b < k+4 && b < limit; b++ {
					bmn := insns[b].Mnemonic
					if bmn == "CBZ" || bmn == "CBNZ" {
						if insns[b].Op0Type == OpReg && insns[b].Op0Reg == loadReg {
							clobbered := false
							for c := k + 1; c < b; c++ {
								if insns[c].Op0Type == OpReg && insns[c].Op0Reg == loadReg {
									clobbered = true
									break
								}
							}
							if clobbered {
								continue
							}
							target, ok := BranchTarget(insns[b])
							if ok {
								return addr, target, i, true
							}
						}
					}
				}
			}
		}
	}

	return 0, 0, 0, false
}

func DetectDispatchOncePattern(insns []Instruction, m *MachOBinary) (blockAddr uint64, skipLabel uint64, stubStart int, found bool) {
	dispatchOnceVA, hasDispatchOnce := m.FindSymbol("dispatch_once")
	if !hasDispatchOnce {
		for _, sec := range m.Sections {
			if sec.Name == "__stubs" || sec.Name == "__stub_helper" {
				continue
			}
		}
		for name, addr := range m.Symbols {
			if len(name) > 0 && (name == "_dispatch_once" || name == "dispatch_once") {
				dispatchOnceVA = addr
				hasDispatchOnce = true
				break
			}
		}
	}

	limit := len(insns)
	if limit > 30 {
		limit = 30
	}

	for i := 0; i < limit-3; i++ {
		mn := insns[i].Mnemonic

		if mn == "ADDS" || mn == "CMN" {
			checkReg := insns[i].Op0Reg
			for b := i + 1; b < i+4 && b < limit; b++ {
				bmn := insns[b].Mnemonic
				if bmn == "B.EQ" || bmn == "B.NE" {
					target, ok := BranchTarget(insns[b])
					if !ok {
						continue
					}
					skipTarget := target

					for bl := b + 1; bl < b+6 && bl < limit; bl++ {
						if insns[bl].Mnemonic == "BL" {
							blTarget, blOK := BranchTarget(insns[bl])
							if !blOK {
								continue
							}
							isDispatchOnce := false
							if hasDispatchOnce && blTarget == dispatchOnceVA {
								isDispatchOnce = true
							}
							stub := m.FindSection("__stubs")
							if stub != nil && blTarget >= stub.Addr && blTarget < stub.Addr+stub.Size {
								isDispatchOnce = true
							}

							if isDispatchOnce {
								for x1 := b + 1; x1 < bl; x1++ {
									xmn := insns[x1].Mnemonic
									if xmn == "LDR" || xmn == "LDUR" || xmn == "ADD" {
										if insns[x1].Op0Type == OpReg && insns[x1].Op0Reg == 1 {
											if insns[x1].Op1Type == OpMem {
												_ = checkReg
												return 0, skipTarget, i, true
											}
											if insns[x1].Op1Type == OpReg {
												prevReg := insns[x1].Op1Reg
												for p := 0; p < x1; p++ {
													if insns[p].Mnemonic == "ADRP" && insns[p].Op0Reg == prevReg {
														page := uint64(insns[p].Op1Imm)
														if insns[x1].Op2Type == OpImm {
															blockAddr = page + uint64(insns[x1].Op2Imm)
														}
													}
												}
												if blockAddr != 0 {
													return blockAddr, skipTarget, i, true
												}
											}
										}
									}
								}
								return 0, skipTarget, i, true
							}
						}
					}
				}
			}
		}
	}

	return 0, 0, 0, false
}

func AnalyzeDecryptionBlock(m *MachOBinary, insns []Instruction, startIdx, endIdx int) (encAddr, decAddr uint64, strLen int, isUnrolled bool) {
	type regState struct {
		tag  string
		addr uint64
	}
	regs := make(map[int]regState)

	strbCount := 0
	cmpImm := int64(0)
	foundCmp := false

	var ldrSources []uint64
	var strTargets []uint64

	for i := startIdx; i < endIdx && i < len(insns); i++ {
		insn := insns[i]
		mn := insn.Mnemonic

		switch mn {
		case "ADRP":
			if insn.Op0Type == OpReg {
				regs[insn.Op0Reg] = regState{tag: "page", addr: uint64(insn.Op1Imm)}
			}

		case "ADD":
			if insn.Op0Type == OpReg && insn.Op1Type == OpReg && insn.Op2Type == OpImm {
				if s, ok := regs[insn.Op1Reg]; ok && s.tag == "page" {
					regs[insn.Op0Reg] = regState{tag: "addr", addr: s.addr + uint64(insn.Op2Imm)}
				}
			}

		case "LDRB", "LDRSB":
			if insn.Op1Type == OpMem {
				if s, ok := regs[insn.Op1Reg]; ok && s.tag == "addr" {
					ldrSources = append(ldrSources, s.addr)
				}
			} else if insn.Op1Type == OpMemReg {
				if s, ok := regs[insn.Op1Reg]; ok && s.tag == "addr" {
					ldrSources = append(ldrSources, s.addr)
				}
			}

		case "STRB", "STURB":
			strbCount++
			if insn.Op1Type == OpMem {
				if s, ok := regs[insn.Op1Reg]; ok && s.tag == "addr" {
					strTargets = append(strTargets, s.addr)
				}
			} else if insn.Op1Type == OpMemReg {
				if s, ok := regs[insn.Op1Reg]; ok && s.tag == "addr" {
					strTargets = append(strTargets, s.addr)
				}
			}

		case "CMP":
			if insn.Op1Type == OpImm {
				cmpImm = insn.Op1Imm
				foundCmp = true
			}
		}
	}

	encAddrs := make(map[uint64]bool)
	decAddrs := make(map[uint64]bool)
	for _, a := range ldrSources {
		encAddrs[a] = true
	}
	for _, a := range strTargets {
		decAddrs[a] = true
	}

	for a := range decAddrs {
		delete(encAddrs, a)
	}

	for a := range encAddrs {
		if encAddr == 0 {
			encAddr = a
		}
	}
	for a := range decAddrs {
		if decAddr == 0 {
			decAddr = a
		}
	}

	if len(ldrSources) > 0 && encAddr == 0 {
		encAddr = ldrSources[0]
	}
	if len(strTargets) > 0 && decAddr == 0 {
		decAddr = strTargets[0]
	}

	if foundCmp && cmpImm > 0 {
		isUnrolled = false
		strLen = int(cmpImm)
	} else if strbCount > 0 {
		isUnrolled = true
		strLen = strbCount
	}

	return encAddr, decAddr, strLen, isUnrolled
}

func FindDecryptionStubs(m *MachOBinary) []DecryptionStub {
	funcs := m.GetFunctions()
	var results []DecryptionStub

	for _, f := range funcs {
		maxAddr := f.Start + 30*4
		if maxAddr > f.End {
			maxAddr = f.End
		}
		insns := WalkInstructions(m, f.Start, maxAddr)
		if len(insns) < 4 {
			continue
		}

		guardAddr, skipLabel, stubStartIdx, found := DetectGuardPattern(insns)
		if !found {
			_, skipLabel, stubStartIdx, found = DetectDispatchOncePattern(insns, m)
			if !found {
				continue
			}
			guardAddr = 0
		}

		stubStartAddr := insns[stubStartIdx].Addr

		blockEndAddr := skipLabel
		if blockEndAddr > f.End {
			blockEndAddr = f.End
		}
		if blockEndAddr <= insns[stubStartIdx].Addr {
			continue
		}

		blockInsns := WalkInstructions(m, insns[stubStartIdx].Addr, blockEndAddr)
		if len(blockInsns) < 3 {
			continue
		}

		encAddr, decAddr, strLen, isUnrolled := AnalyzeDecryptionBlock(m, blockInsns, 0, len(blockInsns))

		if encAddr == 0 && decAddr == 0 && strLen == 0 {
			continue
		}

		var stubEnd uint64
		for i := len(blockInsns) - 1; i >= 0; i-- {
			mn := blockInsns[i].Mnemonic
			if mn == "STRB" || mn == "STURB" || IsAtomicStore(mn) || mn == "STR" {
				stubEnd = blockInsns[i].Addr + 4
				break
			}
		}
		if stubEnd == 0 {
			stubEnd = skipLabel
		}

		results = append(results, DecryptionStub{
			FuncAddr:  f.Start,
			StubStart: stubStartAddr,
			StubEnd:   stubEnd,
			SkipLabel: skipLabel,
			GuardAddr: guardAddr,
			EncAddr:   encAddr,
			DecAddr:   decAddr,
			StringLen: strLen,
			Unrolled:  isUnrolled,
		})
	}

	return results
}
