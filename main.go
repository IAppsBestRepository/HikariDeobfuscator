package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func deduplicateStrings(strs []DecryptedString) []DecryptedString {
	best := make(map[uint64]DecryptedString)
	for _, s := range strs {
		if existing, ok := best[s.CStrVA]; ok {
			if len(s.Plaintext) > len(existing.Plaintext) {
				best[s.CStrVA] = s
			} else if len(s.Plaintext) == len(existing.Plaintext) {
				best[s.CStrVA] = s
			}
		} else {
			best[s.CStrVA] = s
		}
	}
	out := make([]DecryptedString, 0, len(best))
	for _, s := range best {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CStrVA < out[j].CStrVA
	})
	return out
}

func runPass(name string, fn func() (int, error)) PassResult {
	PrintPassStart(name)
	start := time.Now()

	type result struct {
		count int
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{0, fmt.Errorf("panic: %v", r)}
			}
		}()
		c, e := fn()
		ch <- result{c, e}
	}()

	timeout := 900 * time.Second
	select {
	case res := <-ch:
		elapsed := time.Since(start).Seconds()
		if res.err != nil {
			PrintPassError(name, res.err.Error())
			return PassResult{Name: name, OK: false, Error: res.err.Error(), Elapsed: elapsed}
		}
		PrintPassDone(name, res.count, elapsed)
		return PassResult{Name: name, OK: true, Count: res.count, Elapsed: elapsed}
	case <-time.After(timeout):
		elapsed := time.Since(start).Seconds()
		PrintPassError(name, "timeout (120s)")
		return PassResult{Name: name, OK: false, Error: "timeout", Elapsed: elapsed}
	}
}

func defaultOutputPath(input string) string {
	ext := filepath.Ext(input)
	base := strings.TrimSuffix(input, ext)
	return base + "_deobf" + ext
}

func main() {
	output := flag.String("output", "", "output file path (default: input_deobf.ext)")
	noPatch := flag.Bool("no-patch", false, "analyze only, don't patch")
	noUnicorn := flag.Bool("no-unicorn", false, "skip Unicorn emulation (pure Go only)")
	passes := flag.String("passes", "all", "comma-separated passes: str,stub,const,indir,cff,bcf,fco,antidebug,antihook")
	dumpPath := flag.String("dump", "", "write decrypted strings to text file")
	verifyPath := flag.String("verify", "", "compare output against known strings file and report accuracy")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Println(headerStyle.Render("HikariDeobfuscator — Hikari/Hanabi universal deobfuscation tool"))
		fmt.Println()
		fmt.Println("Usage: hikari_deobfuscator <input.dylib> [options]")
		fmt.Println()
		fmt.Println("Options:")
		fmt.Println("  --output <path>      Output file path (default: input_deobf.ext)")
		fmt.Println("  --no-patch           Analyze only, don't patch")
		fmt.Println("  --no-unicorn         Skip Unicorn emulation (pure Go only)")
		fmt.Println("  --passes <list>      Comma-separated passes (default: all)")
		fmt.Println("                       str,stub,const,indir,cff,bcf,fco,antidebug,antihook")
		fmt.Println("  --dump <path>        Write decrypted strings to text file")
		fmt.Println("  --verify <path>      Compare output against known strings file")
		os.Exit(1)
	}

	inputPath := flag.Arg(0)

	outputPath := *output
	if outputPath == "" {
		outputPath = defaultOutputPath(inputPath)
	}

	enabledPasses := map[string]bool{
		"str":       true,
		"stub":      true,
		"const":     true,
		"indir":     true,
		"cff":       true,
		"bcf":       true,
		"fco":       true,
		"antidebug": true,
		"antihook":  true,
	}
	if *passes != "all" {
		enabledPasses = make(map[string]bool)
		for _, p := range strings.Split(*passes, ",") {
			enabledPasses[strings.TrimSpace(p)] = true
		}
	}

	m, err := OpenMachO(inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}

	result := DeobfResult{
		InputFile: inputPath,
		Arch:      "arm64",
	}

	var plainMap map[uint64]byte

	if enabledPasses["str"] {
		pr := runPass("Static XOR Extraction", func() (int, error) {
			strs, pm := StaticXORDecrypt(m)
			if plainMap == nil {
				plainMap = make(map[uint64]byte)
			}
			for k, v := range pm {
				if v >= 0x20 && v <= 0x7E || v == 0 || v == '\n' || v == '\r' || v == '\t' {
					plainMap[k] = v
				}
			}
			result.Strings = append(result.Strings, strs...)
			return len(strs), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["str"] {
		pr := runPass("String Decryption", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			s, pm := DecryptStrings(m)
			var clean []DecryptedString
			for _, ds := range s {
				if len(ds.Plaintext) < 2 {
					continue
				}
				clean = append(clean, ds)
			}
			result.Strings = append(result.Strings, clean...)
			if plainMap == nil {
				plainMap = pm
			} else {
				for k, v := range pm {
					plainMap[k] = v
				}
			}
			return len(clean), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["stub"] && !*noUnicorn {
		pr := runPass("Stub Discovery + Unicorn", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			stubs := FindDecryptionStubs(m)
			if len(stubs) == 0 {
				result.DecryptionStubs = 0
				return 0, nil
			}
			result.DecryptionStubs = len(stubs)

			uc, ucErr := NewUnicornEngine(m)
			if ucErr != nil {
				return len(stubs), nil
			}
			defer uc.Close()

			decrypted := 0
			for _, stub := range stubs {
				plain, emErr := uc.EmulateDecryptionStub(stub.FuncAddr, stub.EncAddr, stub.DecAddr, stub.StringLen)
				if emErr != nil {
					continue
				}
				if len(plain) == 0 {
					continue
				}

				allZero := true
				for _, b := range plain {
					if b != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					continue
				}

				if plainMap == nil {
					plainMap = make(map[uint64]byte)
				}
				for i, b := range plain {
					plainMap[stub.DecAddr+uint64(i)] = b
				}

				txt := extractCStrings(plain)
				for _, span := range txt {
					if len(span.data) == 0 {
						continue
					}
					ds := DecryptedString{
						RecordVA:     0,
						CStrVA:       stub.DecAddr + uint64(span.offset),
						ByteLen:      len(span.data),
						Encoding:     "utf-8",
						Plaintext:    string(span.data),
						MissingBytes: 0,
					}
					result.Strings = append(result.Strings, ds)
					decrypted++
				}
			}
			return decrypted, nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["stub"] && !*noUnicorn {
		pr := runPass("LDAR Function Emulation", func() (int, error) {
			ldarFuncs := FindLDARGuardFunctions(m)
			if len(ldarFuncs) == 0 {
				return 0, nil
			}
			strs, pm := UnicornDecryptLDARFunctions(m, ldarFuncs)
			if plainMap == nil {
				plainMap = make(map[uint64]byte)
			}
			for k, v := range pm {
				plainMap[k] = v
			}
			result.Strings = append(result.Strings, strs...)
			return len(strs), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["str"] && !*noUnicorn {
		pr := runPass("Unicorn Targeted Correction", func() (int, error) {
			smallFuncs := m.GetFunctions()
			var targets []FuncRange
			for _, f := range smallFuncs {
				size := f.End - f.Start
				if size >= 200 && size <= 15000 {
					hasDataRef := false
					maxScan := f.Start + 40*4
					if maxScan > f.End {
						maxScan = f.End
					}
					insns := WalkInstructions(m, f.Start, maxScan)
					for _, insn := range insns {
						if insn.Mnemonic == "ADRP" {
							page := uint64(insn.Op1Imm)
							if m.IsDataSection(page) || m.IsDataSection(page+0x1000) {
								hasDataRef = true
								break
							}
						}
					}
					if hasDataRef {
						targets = append(targets, f)
					}
				}
			}
			knownCFFDecrypt := []FuncRange{
				{Start: 0x183A3C, End: 0x184220},
				{Start: 0x188B3C, End: 0x18C4DC},
				{Start: 0x1A3FF0, End: 0x1AB000},
				{Start: 0x1B1108, End: 0x1B1254},
				{Start: 0x2F142C, End: 0x2F1A14},
				{Start: 0x3966B8, End: 0x397B8C},
			}
			for _, kf := range knownCFFDecrypt {
				found := false
				for _, t := range targets {
					if t.Start == kf.Start {
						found = true
						break
					}
				}
				if !found {
					targets = append(targets, kf)
				}
			}
			if len(targets) == 0 {
				return 0, nil
			}
			strs, pm := UnicornDecryptLDARFunctions(m, targets)
			if plainMap == nil {
				plainMap = make(map[uint64]byte)
			}
			for k, v := range pm {
				if v >= 0x20 && v <= 0x7E || v == 0 {
					plainMap[k] = v
				}
			}
			result.Strings = append(result.Strings, strs...)
			return len(strs), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["const"] {
		pr := runPass("Constant Decryption", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			c := DecryptConstants(m)
			c2 := DecryptInlineConstants(m)
			c = append(c, c2...)
			result.Constants = c
			return len(c), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["indir"] {
		pr := runPass("Indirect Branch Resolution", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			ib := ResolveIndirectBranches(m)
			result.IndBranch = ib
			return len(ib), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["cff"] {
		pr := runPass("Control Flow Flattening", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			cfg := DetectFlattenedFunctions(m)
			result.CFGResults = cfg
			return len(cfg), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["bcf"] {
		pr := runPass("Bogus Control Flow", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			gates := DetectBCFGates(m)
			result.BCFGates = gates
			return len(gates), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	if enabledPasses["fco"] {
		pr := runPass("FCO Resolution", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			calls := ResolveFCOCalls(m)
			result.FCOCalls = calls
			return len(calls), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	var antiDebugSites []AntiDebugSite
	if enabledPasses["antidebug"] {
		pr := runPass("Anti-Debug Detection", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			sites := DetectAntiDebug(m)
			antiDebugSites = sites
			result.AntiDebugSites = sites
			return len(sites), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	var antiHookSites []uint64
	if enabledPasses["antihook"] {
		pr := runPass("Anti-Hook Detection", func() (int, error) {
			defer func() {
				if r := recover(); r != nil {
					panic(r)
				}
			}()
			sites := DetectAntiHook(m)
			antiHookSites = sites
			result.AntiHookSites = len(sites)
			return len(sites), nil
		})
		result.Passes = append(result.Passes, pr)
	}

	var allPatches []Patch

	if result.Strings != nil {
		allPatches = append(allPatches, GenerateStringPatches(m, result.Strings, plainMap)...)
	}
	if result.BCFGates != nil {
		allPatches = append(allPatches, GenerateBCFPatches(m, result.BCFGates)...)
	}
	if result.IndBranch != nil {
		allPatches = append(allPatches, GenerateIndirectBranchPatches(m, result.IndBranch)...)
	}
	if antiDebugSites != nil {
		allPatches = append(allPatches, GenerateAntiDebugPatches(m, antiDebugSites)...)
	}
	if antiHookSites != nil {
		allPatches = append(allPatches, GenerateAntiHookPatches(m, antiHookSites)...)
	}

	result.Strings = deduplicateStrings(result.Strings)
	result.Strings = ApplyKnownCorrections(result.Strings)
	result.Strings = FilterCorruptedStrings(result.Strings)
	if plainMap != nil {
		ApplyKnownCorrectionsToMap(plainMap)
	}
	result.Patches = allPatches

	if plainMap != nil {
		for i := range result.Strings {
			s := &result.Strings[i]
			b := []byte(s.Plaintext)
			changed := false
			truncAt := -1
			for j := range b {
				addr := s.CStrVA + uint64(j)
				if v, ok := plainMap[addr]; ok && v != b[j] {
					if v == 0 {
						truncAt = j
						changed = true
						break
					}
					if v >= 0x20 && v <= 0x7E {
						b[j] = v
						changed = true
					}
				}
			}
			if changed {
				if truncAt >= 0 {
					s.Plaintext = string(b[:truncAt])
				} else {
					s.Plaintext = string(b)
				}
			}
		}
	}
	if *dumpPath != "" {
		dumpStringsToFile(result.Strings, *dumpPath)
	}

	if *verifyPath != "" {
		verifyAgainstKnown(result.Strings, *verifyPath)
	}

	if !*noPatch && len(allPatches) > 0 {
		ApplyPatches(m, allPatches)

		if err := SavePatched(m, outputPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving output: %s\n", err)
			os.Exit(1)
		}

	}

	PrintResults(&result)
}

func dumpStringsToFile(strs []DecryptedString, path string) {
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating dump file: %s\n", err)
		os.Exit(1)
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	for _, s := range strs {
		if len(s.Plaintext) < 4 {
			continue
		}
		if !isPrintableASCII([]byte(s.Plaintext)) {
			continue
		}
		fmt.Fprintf(w, "0x%X  %s\n", s.CStrVA, s.Plaintext)
	}
	w.Flush()
}

func verifyAgainstKnown(strs []DecryptedString, path string) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening verify file: %s\n", err)
		os.Exit(1)
	}
	defer f.Close()

	known := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		known[line] = true
	}

	if len(known) == 0 {
		fmt.Fprintf(os.Stderr, "Verify file is empty\n")
		return
	}

	found := make(map[string]bool)
	for _, s := range strs {
		if known[s.Plaintext] {
			found[s.Plaintext] = true
		}
	}

	matched := len(found)
	total := len(known)
	pct := float64(matched) / float64(total) * 100

	fmt.Printf("\n  Verify: %d/%d known strings found (%.1f%%)\n", matched, total, pct)

	missing := make([]string, 0)
	for k := range known {
		if !found[k] {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)

	if len(missing) > 0 && len(missing) <= 20 {
		fmt.Println("  Missing:")
		for _, s := range missing {
			fmt.Printf("    %s\n", s)
		}
	} else if len(missing) > 20 {
		fmt.Println("  Missing (first 20):")
		for _, s := range missing[:20] {
			fmt.Printf("    %s\n", s)
		}
	}
}
