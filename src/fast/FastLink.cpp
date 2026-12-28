#include "FastLink.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

#include "ExportsTrie.h"
#include "Options.h"
#include "sha256.h"

namespace fast {

// Note: ld64's Options::getInputFiles() gives FileInfo::ordinal as ld::File::Ordinal,
// whose raw value we pass cleanly. Check if any unsupported flag prevents fast path.
static bool checkEligibility(Options& opts, Context& ctx) {
	if (mediocre::config().forceClassic)
		return ctx.fail("disabled by --mediocre64 / LD_MEDIOCRE_NO_FAST");
	if (opts.architecture() != mo::kCPUTypeARM)
		return ctx.fail("non-arm architecture");
	const uint32_t sub = opts.subArchitecture();
	if (sub != mo::kCPUSubTypeARMv7 && sub != mo::kCPUSubTypeARMAll)
		return ctx.fail("non-armv7 subarch");

	switch (opts.outputKind()) {
		case Options::kDynamicExecutable: ctx.isExe = true; break;
		case Options::kDynamicLibrary:    ctx.isDylib = true; break;
		case Options::kObjectFile:        ctx.isReloc = true; break;
		default:                          return ctx.fail("unsupported output kind");
	}

	if (!ctx.isReloc && !opts.makeCompressedDyldInfo())
		return ctx.fail("not compressed dyld info");
	if (opts.hasWeakBitTweaks())
		return ctx.fail("weak bit tweaks");
	if (opts.outputFilePath() == nullptr || opts.outputFilePath()[0] == '\0')
		return ctx.fail("no output path");

	ctx.deadStrip = opts.deadCodeStrip();
	ctx.pie = ctx.isExe && opts.positionIndependentExecutable();
	ctx.noUUID = (opts.UUIDMode() == Options::kUUIDNone);
	ctx.outputPath = opts.outputFilePath();
	ctx.entryName = opts.entryName() ? opts.entryName() : "_main";
	if (ctx.isDylib)
		ctx.installName = opts.installPath() ? opts.installPath() : ctx.outputPath;
	uint32_t minV = opts.platforms().minOS(ld::Platform::iOS);
	if (minV != 0)
		ctx.minOS = minV;
	ctx.textBaseAddr = ctx.isExe ? 0x4000u : 0x0u;
	ctx.imageBaseAddr = ctx.textBaseAddr;
	return true;
}

static uint32_t getOrCreateOutSect(Context& ctx, const char* seg, const char* sect,
                                   uint32_t flags, uint32_t alignExp, bool isZeroFill, bool isSynthetic) {
	for (uint32_t i = 0; i < ctx.outSects.size(); ++i) {
		if (ctx.outSects[i].segName == seg && ctx.outSects[i].sectName == sect) {
			if (alignExp > ctx.outSects[i].alignExp)
				ctx.outSects[i].alignExp = alignExp;
			return i;
		}
	}
	OutputSection os;
	os.segName = seg;
	os.sectName = sect;
	os.flags = flags;
	os.alignExp = alignExp;
	os.isZeroFill = isZeroFill;
	os.isSynthetic = isSynthetic;
	uint32_t idx = static_cast<uint32_t>(ctx.outSects.size());
	ctx.outSects.push_back(std::move(os));
	return idx;
}

struct DyldRebaseRec { uint32_t segIdx; uint32_t segOff; };
struct DyldBindRec { uint32_t segIdx; uint32_t segOff; uint32_t ordinal; const char* name; bool weakImport; bool weakDef; uint32_t lazyOff; };

static void encodeRebaseOpcodes(std::vector<DyldRebaseRec>& recs, std::vector<uint8_t>& out) {
	if (recs.empty())
		return;
	std::sort(recs.begin(), recs.end(), [](const DyldRebaseRec& a, const DyldRebaseRec& b) {
		return (a.segIdx != b.segIdx) ? (a.segIdx < b.segIdx) : (a.segOff < b.segOff);
	});
	// Deduplicate
	recs.erase(std::unique(recs.begin(), recs.end(), [](const DyldRebaseRec& a, const DyldRebaseRec& b) {
		return a.segIdx == b.segIdx && a.segOff == b.segOff;
	}), recs.end());
	out.push_back(mo::kRebaseOpcodeSetTypeImm | mo::kRebaseTypePointer);
	size_t i = 0;
	uint32_t curSeg = UINT32_MAX;
	while (i < recs.size()) {
		const uint32_t seg = recs[i].segIdx;
		uint32_t off = recs[i].segOff;
		if (seg != curSeg) {
			curSeg = seg;
		}
		out.push_back(mo::kRebaseOpcodeSetSegmentAndOffsetUleb | static_cast<uint8_t>(curSeg));
		mo::appendULEB(out, off);
		// Detect constant-stride runs (covers both contiguous pointers and 1-per-TU tables).
		if (i + 1 < recs.size() && recs[i + 1].segIdx == seg) {
			uint32_t step = recs[i + 1].segOff - off;
			size_t run = 2;
			while (i + run < recs.size() && recs[i + run].segIdx == seg &&
			       recs[i + run].segOff == recs[i + run - 1].segOff + step)
				++run;
			if (step == 4u && run <= 15) {
				out.push_back(mo::kRebaseOpcodeDoRebaseImmTimes | static_cast<uint8_t>(run));
				i += run;
				continue;
			}
			if (run >= 3) {
				out.push_back(mo::kRebaseOpcodeDoRebaseUlebTimesSkippingUleb);
				mo::appendULEB(out, run);
				mo::appendULEB(out, step - 4u);
				i += run;
				continue;
			}
		}
		out.push_back(mo::kRebaseOpcodeDoRebaseImmTimes | 1u);
		++i;
	}
	out.push_back(mo::kRebaseOpcodeDone);
	while (out.size() & 3u)
		out.push_back(0);
}

static void encodeBindOpcodes(std::vector<DyldBindRec>& recs, std::vector<uint8_t>& out, bool isWeak) {
	if (recs.empty())
		return;
	std::sort(recs.begin(), recs.end(), [](const DyldBindRec& a, const DyldBindRec& b) {
		if (a.ordinal != b.ordinal) return a.ordinal < b.ordinal;
		int c = std::strcmp(a.name, b.name);
		if (c != 0) return c < 0;
		return (a.segIdx != b.segIdx) ? (a.segIdx < b.segIdx) : (a.segOff < b.segOff);
	});
	uint32_t curOrd = UINT32_MAX;
	const char* curName = nullptr;
	uint32_t curSeg = UINT32_MAX;
	uint32_t curOff = 0;
	for (const auto& r : recs) {
		if (!isWeak && r.ordinal != curOrd) {
			curOrd = r.ordinal;
			if (curOrd <= 15) {
				out.push_back(mo::kBindOpcodeSetDylibOrdinalImm | static_cast<uint8_t>(curOrd));
			} else {
				out.push_back(mo::kBindOpcodeSetDylibOrdinalUleb);
				mo::appendULEB(out, curOrd);
			}
		}
		if (!curName || std::strcmp(curName, r.name) != 0) {
			curName = r.name;
			uint8_t flags = 0;
			if (r.weakImport) flags |= mo::kBindSymbolFlagsWeakImport;
			if (isWeak && !r.weakDef) flags |= mo::kBindSymbolFlagsNonWeakDef;
			out.push_back(mo::kBindOpcodeSetSymbolTrailingFlagsImm | flags);
			out.insert(out.end(), curName, curName + std::strlen(curName) + 1);
			out.push_back(mo::kBindOpcodeSetTypeImm | mo::kBindTypePointer);
		}
		if (r.segIdx != curSeg) {
			curSeg = r.segIdx;
			out.push_back(mo::kBindOpcodeSetSegmentAndOffsetUleb | static_cast<uint8_t>(curSeg));
			mo::appendULEB(out, r.segOff);
		} else if (r.segOff >= curOff) {
			out.push_back(mo::kBindOpcodeAddAddrUleb);
			mo::appendULEB(out, r.segOff - curOff);
		} else {
			out.push_back(mo::kBindOpcodeSetSegmentAndOffsetUleb | static_cast<uint8_t>(curSeg));
			mo::appendULEB(out, r.segOff);
		}
		out.push_back(mo::kBindOpcodeDoBind);
		curOff = r.segOff + 4;
	}
	out.push_back(mo::kBindOpcodeDone);
	while (out.size() & 3u)
		out.push_back(0);
}

struct UnwindRec {
	uint32_t funcSect = kInvalidIdx;
	uint32_t funcOff = 0;
	uint32_t funcLen = 0;
	uint32_t funcAddr = 0;
	uint32_t encoding = 0;
	uint32_t persGsi = kInvalidIdx; // dylib personality sym (if any)
	uint32_t persIdx = 0;           // 1..3 index into personalityArray
	uint32_t lsdaSect = kInvalidIdx;
	uint32_t lsdaOff = 0;
	uint32_t lsdaAddr = 0;
	bool hasLsda = false;
	bool isThumb = false;
};

static bool collectCompactUnwind(Context& ctx, std::vector<UnwindRec>& out,
                                 std::vector<uint32_t>& persSyms) {
	out.clear();
	persSyms.clear();
	auto resolveEntryAddr = [&](const ObjFile& obj, const mo::RelocInfo& ri, uint32_t addend,
	                            uint32_t& tSect, uint32_t& tOff, bool& tThumb, uint32_t& outGsi) -> bool {
		tSect = kInvalidIdx; tOff = 0; tThumb = false; outGsi = kInvalidIdx;
		if (ri.isScattered())
			return ctx.resolveInputAddr(obj, 0, ri.sValue(), tSect, tOff);
		if (ri.isExtern()) {
			uint32_t sn = ri.symNum();
			if (sn >= obj.syms.size() || obj.syms[sn].globalSymIdx == kInvalidIdx)
				return false;
			outGsi = obj.syms[sn].globalSymIdx;
			const GlobalSym& gs = ctx.gsyms[outGsi];
			if (gs.kind != SymDefined)
				return false;
			tSect = gs.sectIdx;
			tOff = gs.value + addend;
			tThumb = gs.isThumb;
			return true;
		}
		return ctx.resolveInputAddr(obj, ri.symNum(), addend, tSect, tOff);
	};

	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		const InputSection& is = ctx.sects[si];
		if (!is.isCompactUnwind || is.size == 0)
			continue;
		if ((is.size % 20u) != 0)
			return ctx.fail("invalid compact_unwind entry size");
		const ObjFile& obj = ctx.objs[is.fileIdx];
		const uint8_t* raw = obj.map.data + is.fileOffset;
		const auto* rels = ctx.relocsOf(is);
		const uint32_t nEntries = is.size / 20u;
		std::vector<int32_t> funcRel(nEntries, -1);
		std::vector<int32_t> persRel(nEntries, -1);
		std::vector<int32_t> lsdaRel(nEntries, -1);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			const uint32_t rAddr = ri.isScattered() ? ri.sAddress() : static_cast<uint32_t>(ri.rAddress);
			const uint32_t ei = rAddr / 20u;
			const uint32_t foff = rAddr % 20u;
			if (ei >= nEntries)
				return ctx.fail("compact_unwind reloc out of bounds");
			if (foff == 0) funcRel[ei] = static_cast<int32_t>(r);
			else if (foff == 12) persRel[ei] = static_cast<int32_t>(r);
			else if (foff == 16) lsdaRel[ei] = static_cast<int32_t>(r);
			if (ri.isScattered()) {
				uint8_t rt = ri.sType();
				if (rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff)
					++r;
			}
		}
		for (uint32_t ei = 0; ei < nEntries; ++ei) {
			const uint8_t* ep = raw + ei * 20u;
			const uint32_t fVal = mo::readU32(ep + 0);
			const uint32_t fLen = mo::readU32(ep + 4);
			uint32_t enc = mo::readU32(ep + 8);
			const uint32_t persVal = mo::readU32(ep + 12);
			const uint32_t lsdaVal = mo::readU32(ep + 16);
			if ((enc & 0x0F000000u) == 0x04000000u)
				return ctx.fail("compact_unwind dwarf fde");
			if (funcRel[ei] < 0)
				continue;

			uint32_t tSect = kInvalidIdx, tOff = 0, fGsi = kInvalidIdx;
			bool tThumb = false;
			if (!resolveEntryAddr(obj, rels[funcRel[ei]], fVal, tSect, tOff, tThumb, fGsi))
				continue;
			if (tSect == kInvalidIdx || !ctx.sects[tSect].live || ctx.sects[tSect].isDebug)
				continue;

			UnwindRec rec;
			rec.funcSect = tSect;
			rec.funcOff = tOff;
			rec.funcLen = fLen;
			rec.encoding = enc & 0x0FFFFFFFu;
			rec.isThumb = tThumb;

			if (persRel[ei] >= 0) {
				uint32_t pSect = kInvalidIdx, pOff = 0, pGsi = kInvalidIdx;
				bool pThumb = false;
				resolveEntryAddr(obj, rels[persRel[ei]], persVal, pSect, pOff, pThumb, pGsi);
				if (pGsi == kInvalidIdx || ctx.gsyms[pGsi].kind != SymDylib)
					return ctx.fail("compact_unwind non-dylib personality");
				uint32_t pidx = 0;
				for (uint32_t i = 0; i < persSyms.size(); ++i) {
					if (persSyms[i] == pGsi) { pidx = i + 1; break; }
				}
				if (pidx == 0) {
					if (persSyms.size() >= 3)
						return ctx.fail("compact_unwind >3 personalities");
					persSyms.push_back(pGsi);
					pidx = static_cast<uint32_t>(persSyms.size());
				}
				rec.persGsi = pGsi;
				rec.persIdx = pidx;
				rec.encoding |= (pidx << 28);
			} else if (persVal != 0) {
				return ctx.fail("compact_unwind raw personality");
			}

			if (lsdaRel[ei] >= 0) {
				uint32_t lSect = kInvalidIdx, lOff = 0, lGsi = kInvalidIdx;
				bool lThumb = false;
				if (!resolveEntryAddr(obj, rels[lsdaRel[ei]], lsdaVal, lSect, lOff, lThumb, lGsi) ||
				    lSect == kInvalidIdx || !ctx.sects[lSect].live)
					return ctx.fail("compact_unwind unresolved lsda");
				rec.lsdaSect = lSect;
				rec.lsdaOff = lOff;
				rec.hasLsda = true;
				rec.encoding |= 0x40000000u; // UNWIND_HAS_LSDA
			} else if (lsdaVal != 0) {
				return ctx.fail("compact_unwind raw lsda");
			}
			out.push_back(rec);
		}
	}
	return true;
}

static uint32_t calcUnwindInfoSize(const std::vector<UnwindRec>& uniq, uint32_t persCount) {
	if (uniq.empty())
		return 0;
	uint32_t lsdaCount = 0;
	for (const auto& u : uniq)
		if (u.hasLsda) ++lsdaCount;
	constexpr uint32_t kMaxPerPage = 511u;
	const uint32_t nPages = static_cast<uint32_t>((uniq.size() + kMaxPerPage - 1) / kMaxPerPage);
	uint32_t sz = 28u + persCount * 4u + (nPages + 1u) * 12u + lsdaCount * 8u;
	uint32_t rem = static_cast<uint32_t>(uniq.size());
	while (rem > 0) {
		uint32_t cnt = std::min(rem, kMaxPerPage);
		sz += 8u + cnt * 8u;
		rem -= cnt;
	}
	return sz;
}

static void emitUnwindInfo(uint8_t* dst, uint32_t imageBase, const std::vector<UnwindRec>& uniq,
                           const std::vector<uint32_t>& persNlpAddrs) {
	constexpr uint32_t kMaxPerPage = 511u;
	const uint32_t nPages = static_cast<uint32_t>((uniq.size() + kMaxPerPage - 1) / kMaxPerPage);
	const uint32_t persCount = static_cast<uint32_t>(persNlpAddrs.size());
	const uint32_t persOff = 28u;
	const uint32_t indexOff = persOff + persCount * 4u;
	const uint32_t lsdaArrayOff = indexOff + (nPages + 1u) * 12u;
	uint32_t lsdaCount = 0;
	for (const auto& u : uniq)
		if (u.hasLsda) ++lsdaCount;
	const uint32_t pagesOff = lsdaArrayOff + lsdaCount * 8u;

	mo::writeU32(dst +  0, 1u);
	mo::writeU32(dst +  4, 28u);
	mo::writeU32(dst +  8, 0u); // commonEncodingsArrayCount
	mo::writeU32(dst + 12, persOff);
	mo::writeU32(dst + 16, persCount);
	mo::writeU32(dst + 20, indexOff);
	mo::writeU32(dst + 24, nPages + 1u);

	for (uint32_t i = 0; i < persCount; ++i)
		mo::writeU32(dst + persOff + i * 4u, persNlpAddrs[i] - imageBase);

	uint32_t curLsdaOff = lsdaArrayOff;
	for (const auto& u : uniq) {
		if (u.hasLsda) {
			mo::writeU32(dst + curLsdaOff + 0, u.funcAddr - imageBase);
			mo::writeU32(dst + curLsdaOff + 4, u.lsdaAddr - imageBase);
			curLsdaOff += 8u;
		}
	}

	uint32_t curPageOff = pagesOff;
	uint32_t lsdaCursor = lsdaArrayOff;
	uint32_t idx = 0;
	for (uint32_t p = 0; p < nPages; ++p) {
		const uint32_t cnt = std::min<uint32_t>(kMaxPerPage, static_cast<uint32_t>(uniq.size()) - idx);
		const uint32_t ie = indexOff + p * 12u;
		mo::writeU32(dst + ie + 0, uniq[idx].funcAddr - imageBase);
		mo::writeU32(dst + ie + 4, curPageOff);
		mo::writeU32(dst + ie + 8, lsdaCursor);
		mo::writeU32(dst + curPageOff + 0, 2u);
		mo::writeU16(dst + curPageOff + 4, 8u);
		mo::writeU16(dst + curPageOff + 6, static_cast<uint16_t>(cnt));
		for (uint32_t k = 0; k < cnt; ++k) {
			const auto& u = uniq[idx + k];
			const uint32_t eo = curPageOff + 8u + k * 8u;
			mo::writeU32(dst + eo + 0, u.funcAddr - imageBase);
			mo::writeU32(dst + eo + 4, u.encoding);
			if (u.hasLsda)
				lsdaCursor += 8u;
		}
		curPageOff += 8u + cnt * 8u;
		idx += cnt;
	}
	const auto& last = uniq.back();
	const uint32_t se = indexOff + nPages * 12u;
	mo::writeU32(dst + se + 0, (last.funcAddr + last.funcLen + 1u) - imageBase);
	mo::writeU32(dst + se + 4, 0u);
	mo::writeU32(dst + se + 8, lsdaArrayOff + lsdaCount * 8u);
}

static bool writeMergedBinary(Context& ctx) {
	const uint64_t tStart = ctx.printStats ? mediocre::nowNs() : 0;
	auto ts = [&]() { return ctx.printStats ? mediocre::nowNs() : 0; };

	// 1. Scan raw relocations across live input sections to discover needed stubs / NLPs.
	auto getOrCreateStub = [&](uint32_t gsi) -> uint32_t {
		GlobalSym& gs = ctx.gsyms[gsi];
		if (gs.stubIdx != kInvalidIdx)
			return gs.stubIdx;
		uint32_t idx = static_cast<uint32_t>(ctx.stubs.size());
		StubEntry se;
		se.globalSymIdx = gsi;
		se.isWeakDef = gs.isWeakDef;
		se.isWeakImport = gs.isWeakImport;
		ctx.stubs.push_back(se);
		gs.stubIdx = idx;
		return idx;
	};

	auto getOrCreateNlp = [&](uint32_t gsi, bool isBinder = false) -> uint32_t {
		if (gsi != kInvalidIdx && ctx.gsyms[gsi].nlpIdx != kInvalidIdx)
			return ctx.gsyms[gsi].nlpIdx;
		uint32_t idx = static_cast<uint32_t>(ctx.nlps.size());
		NlpEntry ne;
		ne.globalSymIdx = gsi;
		ne.isBinder = isBinder;
		ne.isWeakImport = (gsi != kInvalidIdx) ? ctx.gsyms[gsi].isWeakImport : false;
		ctx.nlps.push_back(ne);
		if (gsi != kInvalidIdx)
			ctx.gsyms[gsi].nlpIdx = idx;
		return idx;
	};

	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		const InputSection& is = ctx.sects[si];
		if (!is.live || is.isDebug || is.isCompactUnwind || is.nRelocs == 0)
			continue;
		const ObjFile& obj = ctx.objs[is.fileIdx];
		const auto* rels = ctx.relocsOf(is);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			if (ri.isScattered()) {
				uint8_t rt = ri.sType();
				if (rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff)
					++r; // skip PAIR
				continue;
			}
			uint8_t rt = ri.type();
			if (rt == mo::kArmRelocPair || rt == mo::kArmRelocHalf)
				continue;
			if (!ri.isExtern())
				continue;
			uint32_t sn = ri.symNum();
			if (sn >= obj.syms.size())
				return ctx.fail("reloc symbol index out of range");
			uint32_t gsi = obj.syms[sn].globalSymIdx;
			if (gsi == kInvalidIdx)
				continue;
			const GlobalSym& gs = ctx.gsyms[gsi];
			if (gs.kind == SymDylib &&
			    (rt == mo::kArmRelocBR24 || rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch)) {
				getOrCreateStub(gsi);
			}
		}
	}

	if (!ctx.stubs.empty()) {
		if (ctx.dyldStubBinderIdx == kInvalidIdx || ctx.gsyms[ctx.dyldStubBinderIdx].kind != SymDylib)
			return ctx.fail("missing dyld_stub_binder for lazy stubs");
		getOrCreateNlp(ctx.dyldStubBinderIdx, true);
	}

	// Collect compact unwind entries (including personality & LSDA) before __TEXT/__DATA layout.
	std::vector<UnwindRec> unwindRecs;
	std::vector<uint32_t> unwindPersSyms;
	if (ctx.hasCompactUnwind) {
		if (!collectCompactUnwind(ctx, unwindRecs, unwindPersSyms))
			return false;
		for (uint32_t pGsi : unwindPersSyms)
			getOrCreateNlp(pGsi, false);
	}

	// 2. Group input sections into output sections.
	// Deterministic ordering: __TEXT (__text, __picsymbolstub4, __stub_helper, __cstring, others),
	// then __DATA (__nl_symbol_ptr, __la_symbol_ptr, __data, others, zerofill).
	ctx.outSects.clear();
	// Reserve canonical TEXT sections first.
	getOrCreateOutSect(ctx, "__TEXT", "__text", mo::kSAttrPureInstructions | mo::kSAttrSomeInstructions, 1, false, false);
	if (!ctx.stubs.empty()) {
		ctx.stubSectIdx = getOrCreateOutSect(ctx, "__TEXT", "__picsymbolstub4",
		                                     mo::kSSymbolStubs | mo::kSAttrPureInstructions | mo::kSAttrSomeInstructions, 2, false, true);
		ctx.stubHelperSectIdx = getOrCreateOutSect(ctx, "__TEXT", "__stub_helper",
		                                           mo::kSAttrPureInstructions | mo::kSAttrSomeInstructions, 2, false, true);
	}
	getOrCreateOutSect(ctx, "__TEXT", "__cstring", mo::kSCStringLiterals, 0, false, false);

	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		InputSection& is = ctx.sects[si];
		if (!is.live || is.isDebug || is.isCompactUnwind)
			continue;
		if (is.isTextSect) {
			uint32_t oi = getOrCreateOutSect(ctx, "__TEXT", "__text", is.flags, is.alignExp, false, false);
			is.outSectIdx = oi;
			ctx.outSects[oi].inputSects.push_back(si);
		} else if (is.segKind == 0 && is.isCString && std::strcmp(is.sectName, "__cstring") == 0) {
			uint32_t oi = getOrCreateOutSect(ctx, "__TEXT", "__cstring", is.flags, is.alignExp, false, false);
			is.outSectIdx = oi;
			ctx.outSects[oi].inputSects.push_back(si);
		} else if (is.segKind == 0) {
			uint32_t oi = getOrCreateOutSect(ctx, is.segName, is.sectName, is.flags, is.alignExp, is.isZeroFill, false);
			is.outSectIdx = oi;
			ctx.outSects[oi].inputSects.push_back(si);
		}
	}

	if (!ctx.nlps.empty())
		ctx.nlPtrSectIdx = getOrCreateOutSect(ctx, "__DATA", "__nl_symbol_ptr", mo::kSNonLazySymbolPointers, 2, false, true);
	if (!ctx.stubs.empty())
		ctx.laPtrSectIdx = getOrCreateOutSect(ctx, "__DATA", "__la_symbol_ptr", mo::kSLazySymbolPointers, 2, false, true);
	ctx.dataSectIdx = getOrCreateOutSect(ctx, "__DATA", "__data", mo::kSRegular, 2, false, false);

	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		InputSection& is = ctx.sects[si];
		if (!is.live || is.isDebug || is.isCompactUnwind || is.outSectIdx != kInvalidIdx)
			continue;
		if (is.segKind == 1 && std::strcmp(is.sectName, "__objc_imageinfo") == 0)
			continue;
		if (is.isZeroFill)
			continue;
		uint32_t oi = getOrCreateOutSect(ctx, is.segName, is.sectName, is.flags, is.alignExp, false, false);
		is.outSectIdx = oi;
		ctx.outSects[oi].inputSects.push_back(si);
	}
	// Zero-fill sections at end of __DATA
	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		InputSection& is = ctx.sects[si];
		if (!is.live || is.isDebug || is.isCompactUnwind || is.outSectIdx != kInvalidIdx || !is.isZeroFill)
			continue;
		uint32_t oi = getOrCreateOutSect(ctx, is.segName, is.sectName, is.flags, is.alignExp, true, false);
		is.outSectIdx = oi;
		ctx.outSects[oi].inputSects.push_back(si);
	}

	// Handle __objc_imageinfo merged section (8 bytes: version=0, flags)
	uint32_t objcImgSectIdx = kInvalidIdx;
	if (ctx.hasObjC)
		objcImgSectIdx = getOrCreateOutSect(ctx, "__DATA", "__objc_imageinfo", mo::kSRegular, 2, false, true);

	// Register __TEXT,__unwind_info section if any live compact unwind records exist.
	uint32_t unwindSectIdx = kInvalidIdx;
	if (!unwindRecs.empty())
		unwindSectIdx = getOrCreateOutSect(ctx, "__TEXT", "__unwind_info", mo::kSRegular, 2, false, true);

	// Drop empty non-synthetic sections
	std::vector<uint32_t> sectRemap(ctx.outSects.size(), kInvalidIdx);
	std::vector<OutputSection> compactSects;
	for (uint32_t i = 0; i < ctx.outSects.size(); ++i) {
		const auto& os = ctx.outSects[i];
		bool keep = !os.inputSects.empty() || os.isSynthetic ||
		            (i == ctx.dataSectIdx && !ctx.stubs.empty());
		if (!keep)
			continue;
		sectRemap[i] = static_cast<uint32_t>(compactSects.size());
		compactSects.push_back(os);
	}
	ctx.outSects = std::move(compactSects);
	auto remap = [&](uint32_t& idx) { if (idx != kInvalidIdx) idx = sectRemap[idx]; };
	remap(ctx.stubSectIdx);
	remap(ctx.stubHelperSectIdx);
	remap(ctx.nlPtrSectIdx);
	remap(ctx.laPtrSectIdx);
	remap(ctx.dataSectIdx);
	remap(objcImgSectIdx);
	remap(unwindSectIdx);
	for (auto& is : ctx.sects)
		remap(is.outSectIdx);

	// Set synthetic section sizes
	if (ctx.stubSectIdx != kInvalidIdx) {
		ctx.outSects[ctx.stubSectIdx].size = static_cast<uint32_t>(ctx.stubs.size() * 16u);
		ctx.outSects[ctx.stubSectIdx].reserved2 = 16u;
	}
	if (ctx.stubHelperSectIdx != kInvalidIdx)
		ctx.outSects[ctx.stubHelperSectIdx].size = 36u + static_cast<uint32_t>(ctx.stubs.size() * 12u);
	if (ctx.nlPtrSectIdx != kInvalidIdx)
		ctx.outSects[ctx.nlPtrSectIdx].size = static_cast<uint32_t>(ctx.nlps.size() * 4u);
	if (ctx.laPtrSectIdx != kInvalidIdx)
		ctx.outSects[ctx.laPtrSectIdx].size = static_cast<uint32_t>(ctx.stubs.size() * 4u);
	if (objcImgSectIdx != kInvalidIdx)
		ctx.outSects[objcImgSectIdx].size = 8u;
	if (unwindSectIdx != kInvalidIdx)
		ctx.outSects[unwindSectIdx].size = calcUnwindInfoSize(unwindRecs, static_cast<uint32_t>(unwindPersSyms.size())); // upper bound before dedup

	// Compute merged input section offsets inside each output section.
	for (uint32_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		OutputSection& os = ctx.outSects[oi];
		uint32_t off = 0;
		if (oi == ctx.dataSectIdx && !ctx.stubs.empty())
			off = 4u; // reserve __dyld_private image cache slot at offset 0
		for (uint32_t si : os.inputSects) {
			InputSection& is = ctx.sects[si];
			off = mo::alignUp(off, mo::alignPow2(is.alignExp));
			is.outOffset = off;
			off += is.size;
		}
		if (!os.isSynthetic)
			os.size = off;
		else if (oi == ctx.dataSectIdx)
			os.size = off;
	}

	// Build segments: __PAGEZERO (exe), __TEXT, __DATA, extra, __LINKEDIT
	auto countSegSects = [&](const char* name) {
		uint32_t c = 0;
		for (const auto& os : ctx.outSects)
			if (os.segName == name) ++c;
		return c;
	};
	const uint32_t textSects = countSegSects("__TEXT");
	const uint32_t dataSects = countSegSects("__DATA");

	// Pre-calculate exact load commands size to place __TEXT,__text right after headers (page-aligned tail).
	uint32_t nCmds = 0;
	uint32_t sizeofCmds = 0;
	auto addCmdSize = [&](uint32_t sz) { ++nCmds; sizeofCmds += sz; };
	if (ctx.isExe) addCmdSize(sizeof(mo::SegmentCommand)); // __PAGEZERO
	addCmdSize(sizeof(mo::SegmentCommand) + textSects * sizeof(mo::Section32));
	addCmdSize(sizeof(mo::SegmentCommand) + dataSects * sizeof(mo::Section32));
	addCmdSize(sizeof(mo::SegmentCommand)); // __LINKEDIT
	if (ctx.isDylib) addCmdSize(mo::alignUp(sizeof(mo::DylibCommand) + static_cast<uint32_t>(ctx.installName.size()) + 1u, 4u));
	addCmdSize(sizeof(mo::DyldInfoCommand));
	addCmdSize(sizeof(mo::SymtabCommand));
	addCmdSize(sizeof(mo::DysymtabCommand));
	if (ctx.isExe) addCmdSize(mo::alignUp(sizeof(mo::DylinkerCommand) + 16u, 4u)); // "/usr/lib/dyld\0"
	if (!ctx.noUUID) addCmdSize(sizeof(mo::UUIDCommand));
	addCmdSize(sizeof(mo::VersionMinCommand));
	addCmdSize(sizeof(mo::SourceVersionCommand));
	if (ctx.isExe) addCmdSize(sizeof(mo::EntryPointCommand));
	for (uint32_t di : ctx.usedDylibs) {
		addCmdSize(mo::alignUp(sizeof(mo::DylibCommand) + static_cast<uint32_t>(ctx.dylibs[di].installName.size()) + 1u, 4u));
	}
	addCmdSize(sizeof(mo::LinkeditDataCommand)); // LC_FUNCTION_STARTS

	const uint32_t headerEnd = static_cast<uint32_t>(sizeof(mo::MachHeader)) + sizeofCmds;
	static constexpr uint32_t kSegAlign = 0x4000u;

	// Assign __TEXT layout (and insert single midpoint branch-island pool inside __text if needed).
	uint32_t textOutSectIdx = kInvalidIdx;
	for (uint32_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		if (ctx.outSects[oi].segName == "__TEXT" && ctx.outSects[oi].sectName == "__text") {
			textOutSectIdx = oi;
			break;
		}
	}
	uint32_t islandPoolOffInText = 0;
	uint32_t islandInsertSplitIdx = 0;
	mediocre::FlatMap<uint64_t, uint32_t, mediocre::DefaultHash> islandMap;
	bool needIslandPass = false;

	auto layoutTextAndData = [&](uint32_t extraIslandBytes, uint32_t splitIdx,
	                             uint32_t& outTextFileSize, uint32_t& outTextVmSize,
	                             uint32_t& outDataFileOff, uint32_t& outDataVmAddr,
	                             uint32_t& outDataFileSize, uint32_t& outDataVmSize) {
		uint32_t curFileOff = headerEnd;
		uint32_t curVmAddr = ctx.textBaseAddr + headerEnd;
		for (uint32_t oi = 0; oi < ctx.outSects.size(); ++oi) {
			OutputSection& os = ctx.outSects[oi];
			if (os.segName != "__TEXT")
				continue;
			uint32_t a = mo::alignPow2(os.alignExp);
			curVmAddr = mo::alignUp(curVmAddr, a);
			curFileOff = curVmAddr - ctx.textBaseAddr;
			os.vmAddr = curVmAddr;
			os.fileOff = curFileOff;
			if (oi == textOutSectIdx && extraIslandBytes > 0) {
				uint32_t off = 0;
				for (uint32_t k = 0; k < os.inputSects.size(); ++k) {
					if (k == splitIdx) {
						off = mo::alignUp(off, 4u);
						islandPoolOffInText = off;
						off += extraIslandBytes;
					}
					InputSection& is = ctx.sects[os.inputSects[k]];
					off = mo::alignUp(off, mo::alignPow2(is.alignExp));
					is.outOffset = off;
					is.outAddr = os.vmAddr + off;
					off += is.size;
				}
				if (splitIdx >= os.inputSects.size()) {
					off = mo::alignUp(off, 4u);
					islandPoolOffInText = off;
					off += extraIslandBytes;
				}
				os.size = off;
			} else {
				for (uint32_t si : os.inputSects)
					ctx.sects[si].outAddr = os.vmAddr + ctx.sects[si].outOffset;
			}
			curVmAddr += os.size;
			curFileOff += os.size;
		}
		outTextFileSize = mo::alignUp(curFileOff, kSegAlign);
		outTextVmSize = outTextFileSize;

		outDataFileOff = outTextFileSize;
		outDataVmAddr = ctx.textBaseAddr + outTextVmSize;
		curFileOff = outDataFileOff;
		curVmAddr = outDataVmAddr;
		uint32_t dataFileEnd = outDataFileOff;
		for (uint32_t oi = 0; oi < ctx.outSects.size(); ++oi) {
			OutputSection& os = ctx.outSects[oi];
			if (os.segName != "__DATA")
				continue;
			uint32_t a = mo::alignPow2(os.alignExp);
			curVmAddr = mo::alignUp(curVmAddr, a);
			os.vmAddr = curVmAddr;
			if (!os.isZeroFill) {
				curFileOff = outDataFileOff + (curVmAddr - outDataVmAddr);
				os.fileOff = curFileOff;
				dataFileEnd = curFileOff + os.size;
			} else {
				os.fileOff = 0;
			}
			for (uint32_t si : os.inputSects)
				ctx.sects[si].outAddr = os.vmAddr + ctx.sects[si].outOffset;
			curVmAddr += os.size;
		}
		outDataFileSize = mo::alignUp(dataFileEnd - outDataFileOff, kSegAlign);
		outDataVmSize = mo::alignUp(curVmAddr - outDataVmAddr, kSegAlign);
	};

	uint32_t textFileSize = 0, textVmSize = 0;
	uint32_t dataFileOff = 0, dataVmAddr = 0, dataFileSize = 0, dataVmSize = 0;
	layoutTextAndData(0, 0, textFileSize, textVmSize, dataFileOff, dataVmAddr, dataFileSize, dataVmSize);

	// Check for out-of-range ARM/Thumb branches only when __TEXT >= 14 MiB.
	if (textOutSectIdx != kInvalidIdx && textVmSize >= 0x00E00000u) {
		const auto& tSects = ctx.outSects[textOutSectIdx].inputSects;
		uint32_t halfSize = ctx.outSects[textOutSectIdx].size / 2u;
		for (uint32_t k = 0; k < tSects.size(); ++k) {
			if (ctx.sects[tSects[k]].outOffset >= halfSize) {
				islandInsertSplitIdx = k;
				break;
			}
		}
		auto assignStubTmp = [&]() {
			if (ctx.stubSectIdx != kInvalidIdx) {
				for (uint32_t i = 0; i < ctx.stubs.size(); ++i)
					ctx.stubs[i].stubAddr = ctx.outSects[ctx.stubSectIdx].vmAddr + i * 16u;
			}
		};
		assignStubTmp();

		struct IslandSpec { bool callerThumb; bool targetThumb; bool isStub; uint32_t refIdx; uint32_t refOff; };
		std::vector<IslandSpec> specs;
		auto registerIsland = [&](bool callerThumb, bool targetThumb, bool isStub, uint32_t refIdx, uint32_t refOff) {
			uint64_t h = (static_cast<uint64_t>(refIdx) * 1099511628211ULL) ^
			             (static_cast<uint64_t>(refOff) << 3) ^
			             (callerThumb ? 1ULL : 0ULL) ^
			             (targetThumb ? 2ULL : 0ULL) ^
			             (isStub ? 4ULL : 0ULL);
			auto [it, inserted] = islandMap.try_emplace(h, static_cast<uint32_t>(specs.size()));
			if (!inserted) {
				const auto& ex = specs[it->second];
				if (ex.callerThumb == callerThumb && ex.targetThumb == targetThumb &&
				    ex.isStub == isStub && ex.refIdx == refIdx && ex.refOff == refOff)
					return;
				// Rare hash collision: linear scan.
				for (uint32_t i = 0; i < specs.size(); ++i) {
					const auto& s = specs[i];
					if (s.callerThumb == callerThumb && s.targetThumb == targetThumb &&
					    s.isStub == isStub && s.refIdx == refIdx && s.refOff == refOff)
						return;
				}
			}
			specs.push_back({callerThumb, targetThumb, isStub, refIdx, refOff});
		};
		auto needsIsland = [](uint32_t pcAddr, uint32_t targetAddr, bool callerThumb) -> bool {
			int64_t disp = static_cast<int64_t>(targetAddr) - static_cast<int64_t>(pcAddr + (callerThumb ? 4u : 8u));
			return callerThumb ? (disp < -16000000LL || disp > 16000000LL)
			                   : (disp < -32000000LL || disp > 32000000LL);
		};
		for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
			const InputSection& is = ctx.sects[si];
			if (!is.live || is.outSectIdx == kInvalidIdx || is.nRelocs == 0)
				continue;
			const ObjFile& obj = ctx.objs[is.fileIdx];
			const auto* rels = ctx.relocsOf(is);
			for (uint32_t r = 0; r < is.nRelocs; ++r) {
				const auto& ri = rels[r];
				if (ri.isScattered()) {
					uint8_t rt = ri.sType();
					if (rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) {
						++r;
						continue;
					}
					if (rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch || rt == mo::kArmRelocBR24) {
						bool ct = (rt != mo::kArmRelocBR24);
						uint32_t sA = kInvalidIdx, oA = 0;
						if (ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA)) {
							if (needsIsland(is.outAddr + ri.sAddress(), ctx.sects[sA].outAddr + oA, ct))
								registerIsland(ct, ct, false, sA, oA);
						}
					}
					continue;
				}
				uint8_t rt = ri.type();
				if (rt != mo::kArmThumbRelocBR22 && rt != mo::kArmThumb32BitBranch && rt != mo::kArmRelocBR24)
					continue;
				bool ct = (rt != mo::kArmRelocBR24);
				uint32_t pcAddr = is.outAddr + static_cast<uint32_t>(ri.rAddress);
				if (ri.isExtern()) {
					uint32_t sn = ri.symNum();
					if (sn >= obj.syms.size() || obj.syms[sn].globalSymIdx == kInvalidIdx)
						continue;
					const GlobalSym& gs = ctx.gsyms[obj.syms[sn].globalSymIdx];
					if (gs.kind == SymDylib) {
						if (needsIsland(pcAddr, ctx.stubs[gs.stubIdx].stubAddr, ct))
							registerIsland(ct, false, true, gs.stubIdx, 0);
					} else if (gs.kind == SymDefined) {
						if (needsIsland(pcAddr, ctx.sects[gs.sectIdx].outAddr + gs.value, ct))
							registerIsland(ct, gs.isThumb, false, gs.sectIdx, gs.value);
					}
				} else {
					uint32_t sectNum1 = ri.symNum();
					if (sectNum1 >= 1 && sectNum1 <= obj.sectCount) {
						const uint8_t* loc = obj.map.data + is.fileOffset + static_cast<uint32_t>(ri.rAddress);
						uint32_t origTarget = 0;
						bool tThumb = false;
						if (ct) {
							uint16_t hw1 = mo::readU16(loc), hw2 = mo::readU16(loc + 2);
							uint32_t S = (hw1 >> 10) & 1u, J1 = (hw2 >> 13) & 1u, J2 = (hw2 >> 11) & 1u;
							uint32_t I1 = (~(J1 ^ S)) & 1u, I2 = (~(J2 ^ S)) & 1u;
							int32_t imm = static_cast<int32_t>((S << 24) | (I1 << 23) | (I2 << 22) | ((hw1 & 0x3FFu) << 12) | ((hw2 & 0x7FFu) << 1));
							if (S) imm |= ~0x01FFFFFF;
							origTarget = (is.origAddr + static_cast<uint32_t>(ri.rAddress) + 4u) + static_cast<uint32_t>(imm);
							tThumb = true;
						} else {
							uint32_t insn = mo::readU32(loc);
							int32_t disp = static_cast<int32_t>((insn & 0x00FFFFFFu) << 2);
							if (disp & 0x02000000) disp |= ~0x03FFFFFF;
							bool isBLX = (insn & 0xFE000000u) == 0xFA000000u;
							if (isBLX) disp |= static_cast<int32_t>((insn >> 23) & 2u);
							origTarget = (is.origAddr + static_cast<uint32_t>(ri.rAddress) + 8u) + static_cast<uint32_t>(disp);
							tThumb = isBLX;
						}
						uint32_t tSect = kInvalidIdx, tOff = 0;
						if (ctx.resolveInputAddr(obj, sectNum1, origTarget, tSect, tOff) &&
						    needsIsland(pcAddr, ctx.sects[tSect].outAddr + tOff, ct)) {
							registerIsland(ct, tThumb, false, tSect, tOff);
						}
					}
				}
			}
		}
		if (!specs.empty()) {
			needIslandPass = true;
			const uint32_t poolBytes = static_cast<uint32_t>(specs.size()) * 16u;
			layoutTextAndData(poolBytes, islandInsertSplitIdx, textFileSize, textVmSize,
			                  dataFileOff, dataVmAddr, dataFileSize, dataVmSize);
			const uint32_t poolBaseAddr = ctx.outSects[textOutSectIdx].vmAddr + islandPoolOffInText;
			ctx.islands.resize(specs.size());
			islandMap.clear();
			for (uint32_t i = 0; i < specs.size(); ++i) {
				const auto& sp = specs[i];
				IslandEntry ie;
				ie.callerIsThumb = sp.callerThumb;
				ie.targetIsThumb = sp.targetThumb;
				ie.islandAddr = poolBaseAddr + i * 16u;
				ie.targetAddr = sp.isStub ? (ctx.outSects[ctx.stubSectIdx].vmAddr + sp.refIdx * 16u)
				                          : (ctx.sects[sp.refIdx].outAddr + sp.refOff);
				ctx.islands[i] = ie;
				// Key lookup in reloc pass uses final (callerThumb, targetAddr, targetIsThumb).
				uint64_t fkey = (static_cast<uint64_t>(ie.targetAddr) << 2) |
				                (ie.targetIsThumb ? 2ULL : 0ULL) |
				                (ie.callerIsThumb ? 1ULL : 0ULL);
				islandMap.try_emplace(fkey, i);
			}
		}
	}

	if (ctx.dataSectIdx != kInvalidIdx && !ctx.stubs.empty())
		ctx.dyldPrivateAddr = ctx.outSects[ctx.dataSectIdx].vmAddr;

	// Fill segment list (dyld segment indices match LC_SEGMENT order!)
	if (ctx.isExe) {
		OutputSegment pz;
		pz.name = "__PAGEZERO";
		pz.vmAddr = 0;
		pz.vmSize = 0x4000u;
		ctx.outSegs.push_back(pz);
	}
	ctx.textSegIdx = static_cast<uint32_t>(ctx.outSegs.size());
	{
		OutputSegment ts;
		ts.name = "__TEXT";
		ts.vmAddr = ctx.textBaseAddr;
		ts.vmSize = textVmSize;
		ts.fileOff = 0;
		ts.fileSize = textFileSize;
		ts.maxProt = mo::kVMProtRead | mo::kVMProtExecute;
		ts.initProt = mo::kVMProtRead | mo::kVMProtExecute;
		ctx.outSegs.push_back(ts);
	}
	ctx.dataSegIdx = static_cast<uint32_t>(ctx.outSegs.size());
	{
		OutputSegment ds;
		ds.name = "__DATA";
		ds.vmAddr = dataVmAddr;
		ds.vmSize = dataVmSize;
		ds.fileOff = dataFileOff;
		ds.fileSize = dataFileSize;
		ds.maxProt = mo::kVMProtRead | mo::kVMProtWrite;
		ds.initProt = mo::kVMProtRead | mo::kVMProtWrite;
		ctx.outSegs.push_back(ds);
	}
	ctx.linkeditSegIdx = static_cast<uint32_t>(ctx.outSegs.size());
	const uint32_t linkeditFileOff = dataFileOff + dataFileSize;
	const uint32_t linkeditVmAddr = dataVmAddr + dataVmSize;

	// Assign stub/nlp/lazy addresses
	if (ctx.stubSectIdx != kInvalidIdx) {
		for (uint32_t i = 0; i < ctx.stubs.size(); ++i) {
			ctx.stubs[i].stubAddr = ctx.outSects[ctx.stubSectIdx].vmAddr + i * 16u;
			ctx.stubs[i].lazyPtrAddr = ctx.outSects[ctx.laPtrSectIdx].vmAddr + i * 4u;
			ctx.stubs[i].helperAddr = ctx.outSects[ctx.stubHelperSectIdx].vmAddr + 36u + i * 12u;
		}
		ctx.stubHelperHdrAddr = ctx.outSects[ctx.stubHelperSectIdx].vmAddr;
	}
	if (ctx.nlPtrSectIdx != kInvalidIdx) {
		for (uint32_t i = 0; i < ctx.nlps.size(); ++i)
			ctx.nlps[i].nlpAddr = ctx.outSects[ctx.nlPtrSectIdx].vmAddr + i * 4u;
	}

	// Build symbol table section indices (1-based across all output sections in segment order).
	std::vector<uint8_t> outSectNum1(ctx.outSects.size(), 0);
	{
		uint8_t idx = 1;
		for (uint32_t i = 0; i < ctx.outSects.size(); ++i)
			if (ctx.outSects[i].segName == "__TEXT") outSectNum1[i] = idx++;
		for (uint32_t i = 0; i < ctx.outSects.size(); ++i)
			if (ctx.outSects[i].segName == "__DATA") outSectNum1[i] = idx++;
	}

	// 3. Build dyld bind/lazy/weak/rebase records + check branch range (branch islands fallback/check).
	std::vector<DyldRebaseRec> rebaseRecs;
	std::vector<DyldBindRec> bindRecs;
	std::vector<DyldBindRec> weakRecs;
	std::vector<uint8_t> lazyBindBytes;

	for (const auto& ne : ctx.nlps) {
		const GlobalSym& gs = ctx.gsyms[ne.globalSymIdx];
		bindRecs.push_back({ctx.dataSegIdx, ne.nlpAddr - dataVmAddr,
		                    ctx.dylibs[gs.fileIdx].dylibOrdinal, gs.name.data(),
		                    ne.isWeakImport, false, 0});
	}
	for (auto& se : ctx.stubs) {
		const GlobalSym& gs = ctx.gsyms[se.globalSymIdx];
		uint32_t segOff = se.lazyPtrAddr - dataVmAddr;
		rebaseRecs.push_back({ctx.dataSegIdx, segOff});
		se.lazyInfoOff = static_cast<uint32_t>(lazyBindBytes.size());
		lazyBindBytes.push_back(mo::kBindOpcodeSetSegmentAndOffsetUleb | static_cast<uint8_t>(ctx.dataSegIdx));
		mo::appendULEB(lazyBindBytes, segOff);
		uint32_t ord = ctx.dylibs[gs.fileIdx].dylibOrdinal;
		if (ord <= 15) {
			lazyBindBytes.push_back(mo::kBindOpcodeSetDylibOrdinalImm | static_cast<uint8_t>(ord));
		} else {
			lazyBindBytes.push_back(mo::kBindOpcodeSetDylibOrdinalUleb);
			mo::appendULEB(lazyBindBytes, ord);
		}
		uint8_t flags = se.isWeakImport ? mo::kBindSymbolFlagsWeakImport : 0;
		lazyBindBytes.push_back(mo::kBindOpcodeSetSymbolTrailingFlagsImm | flags);
		lazyBindBytes.insert(lazyBindBytes.end(), gs.name.data(), gs.name.data() + gs.name.size() + 1);
		lazyBindBytes.push_back(mo::kBindOpcodeDoBind);
		lazyBindBytes.push_back(mo::kBindOpcodeDone);
	}

	// Collect pointer rebases/binds using 1 RelocScan per worker chunk (instead of 1 per subsection!).
	struct RelocScan {
		std::vector<DyldRebaseRec> rebases;
		std::vector<DyldBindRec> binds;
	};
	const unsigned nScanThreads = std::max(1u, mediocre::effectiveThreads());
	const size_t nSectsTotal = ctx.sects.size();
	const size_t nChunks = (nSectsTotal < 256 || nScanThreads <= 1) ? 1 : std::min<size_t>(nScanThreads, nSectsTotal);
	std::vector<RelocScan> scans(nChunks);
	mediocre::parallelFor(nChunks, [&](size_t ci) {
		const size_t beg = (nSectsTotal * ci) / nChunks;
		const size_t end = (nSectsTotal * (ci + 1)) / nChunks;
		RelocScan& sc = scans[ci];
		for (size_t si = beg; si < end; ++si) {
			const InputSection& is = ctx.sects[si];
			if (!is.live || is.segKind != 1 || is.isZeroFill || is.outSectIdx == kInvalidIdx || is.nRelocs == 0)
				continue;
			const ObjFile& obj = ctx.objs[is.fileIdx];
			const auto* rels = ctx.relocsOf(is);
			for (uint32_t r = 0; r < is.nRelocs; ++r) {
				const auto& ri = rels[r];
				if (ri.isScattered()) {
					uint8_t rt = ri.sType();
					if (rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) {
						++r;
					} else if (rt == mo::kArmRelocVanilla) {
						uint32_t off = is.outAddr + ri.sAddress() - dataVmAddr;
						sc.rebases.push_back({ctx.dataSegIdx, off});
					}
					continue;
				}
				uint8_t rt = ri.type();
				if (rt != mo::kArmRelocVanilla)
					continue;
				uint32_t off = is.outAddr + static_cast<uint32_t>(ri.rAddress) - dataVmAddr;
				if (ri.isExtern()) {
					uint32_t sn = ri.symNum();
					if (sn < obj.syms.size() && obj.syms[sn].globalSymIdx != kInvalidIdx) {
						const GlobalSym& gs = ctx.gsyms[obj.syms[sn].globalSymIdx];
						if (gs.kind == SymDylib) {
							sc.binds.push_back({ctx.dataSegIdx, off,
							                    ctx.dylibs[gs.fileIdx].dylibOrdinal,
							                    gs.name.data(), gs.isWeakImport, false, 0});
						} else if (gs.kind == SymDefined) {
							sc.rebases.push_back({ctx.dataSegIdx, off});
						}
					}
				} else {
					sc.rebases.push_back({ctx.dataSegIdx, off});
				}
			}
		}
	});
	size_t totalReb = rebaseRecs.size(), totalBnd = bindRecs.size();
	for (const auto& sc : scans) { totalReb += sc.rebases.size(); totalBnd += sc.binds.size(); }
	rebaseRecs.reserve(totalReb);
	bindRecs.reserve(totalBnd);
	for (auto& sc : scans) {
		rebaseRecs.insert(rebaseRecs.end(), sc.rebases.begin(), sc.rebases.end());
		bindRecs.insert(bindRecs.end(), sc.binds.begin(), sc.binds.end());
	}

	// Encode dyld info streams
	const uint64_t tDyld0 = ts();
	std::vector<uint8_t> rebaseBytes, bindBytes, weakBindBytes;
	encodeRebaseOpcodes(rebaseRecs, rebaseBytes);
	encodeBindOpcodes(bindRecs, bindBytes, false);
	encodeBindOpcodes(weakRecs, weakBindBytes, true);
	while (lazyBindBytes.size() & 3u)
		lazyBindBytes.push_back(0);

	// Pre-collect & parallel-sort external defined symbols ONCE (shared by symTab and ExportsTrie!)
	std::vector<uint32_t> extDefIdx, undefIdx;
	extDefIdx.reserve(ctx.gsyms.size());
	undefIdx.reserve(64);
	bool hasWeakDefs = false;
	for (uint32_t gi = 0; gi < ctx.gsyms.size(); ++gi) {
		const GlobalSym& gs = ctx.gsyms[gi];
		if (gs.kind == SymDefined) {
			const InputSection& is = ctx.sects[gs.sectIdx];
			if (!is.live || is.outSectIdx == kInvalidIdx || gs.isPrivateExtern)
				continue;
			if (gs.isWeakDef)
				hasWeakDefs = true;
			extDefIdx.push_back(gi);
		} else if (gs.kind == SymDylib) {
			undefIdx.push_back(gi);
		}
	}
	struct NameIdx { std::string_view name; uint32_t gi; };
	auto sortKeys = [&](std::vector<uint32_t>& vec) {
		if (vec.size() <= 1) return;
		std::vector<NameIdx> keys(vec.size());
		for (size_t i = 0; i < vec.size(); ++i)
			keys[i] = { ctx.gsyms[vec[i]].name, vec[i] };
		auto cmp = [](const NameIdx& a, const NameIdx& b) noexcept {
			const size_t n = std::min(a.name.size(), b.name.size());
			const int c = (n > 0) ? std::memcmp(a.name.data(), b.name.data(), n) : 0;
			return (c != 0) ? (c < 0) : (a.name.size() < b.name.size());
		};
		const unsigned threads = mediocre::effectiveThreads();
		if (keys.size() < 4096 || threads <= 1) {
			std::sort(keys.begin(), keys.end(), cmp);
		} else {
			const size_t chunks = std::min<size_t>(threads, 8);
			std::vector<size_t> bounds(chunks + 1);
			for (size_t c = 0; c <= chunks; ++c) bounds[c] = (keys.size() * c) / chunks;
			mediocre::parallelFor(chunks, [&](size_t c) {
				std::sort(keys.begin() + static_cast<ptrdiff_t>(bounds[c]),
				          keys.begin() + static_cast<ptrdiff_t>(bounds[c + 1]), cmp);
			});
			for (size_t step = 1; step < chunks; step *= 2) {
				const size_t pairs = (chunks + step * 2 - 1) / (step * 2);
				mediocre::parallelFor(pairs, [&](size_t p) {
					const size_t left = p * step * 2, mid = left + step;
					if (mid >= chunks) return;
					std::inplace_merge(keys.begin() + static_cast<ptrdiff_t>(bounds[left]),
					                   keys.begin() + static_cast<ptrdiff_t>(bounds[mid]),
					                   keys.begin() + static_cast<ptrdiff_t>(bounds[std::min(chunks, mid + step)]), cmp);
				});
			}
		}
		for (size_t i = 0; i < vec.size(); ++i) vec[i] = keys[i].gi;
	};
	sortKeys(extDefIdx);
	sortKeys(undefIdx);
	const uint64_t tSort1 = ts();

	// Sort & deduplicate compact unwind records using final outAddr (clear Thumb bit).
	std::vector<uint32_t> unwindPersNlpAddrs;
	if (unwindSectIdx != kInvalidIdx && !unwindRecs.empty()) {
		for (uint32_t pGsi : unwindPersSyms)
			unwindPersNlpAddrs.push_back(ctx.nlps[ctx.gsyms[pGsi].nlpIdx].nlpAddr);
		for (auto& ur : unwindRecs) {
			ur.funcAddr = (ctx.sects[ur.funcSect].outAddr + ur.funcOff) & ~1u;
			if (ur.hasLsda)
				ur.lsdaAddr = ctx.sects[ur.lsdaSect].outAddr + ur.lsdaOff;
		}
		std::sort(unwindRecs.begin(), unwindRecs.end(), [](const UnwindRec& a, const UnwindRec& b) {
			return a.funcAddr < b.funcAddr;
		});
		std::vector<UnwindRec> uniq;
		uniq.reserve(unwindRecs.size());
		for (const auto& ur : unwindRecs) {
			if (!uniq.empty() && !ur.hasLsda && !uniq.back().hasLsda &&
			    uniq.back().encoding == ur.encoding && uniq.back().persIdx == ur.persIdx) {
				uint32_t prevEnd = uniq.back().funcAddr + uniq.back().funcLen;
				uint32_t curEnd = ur.funcAddr + ur.funcLen;
				if (curEnd > prevEnd)
					uniq.back().funcLen = curEnd - uniq.back().funcAddr;
				continue;
			}
			uniq.push_back(ur);
		}
		unwindRecs = std::move(uniq);
		ctx.outSects[unwindSectIdx].size = calcUnwindInfoSize(unwindRecs, static_cast<uint32_t>(unwindPersNlpAddrs.size()));
	}

	// Build export trie, function starts, and symtab IN PARALLEL (all independent after sort!).
	std::vector<mach_o::ExportsTrie::Export> exports;
	std::unique_ptr<mach_o::ExportsTrie> triePtr;
	size_t exportSize = 0;
	const uint8_t* exportBytes = nullptr;

	std::vector<uint8_t> fnStartBytes;
	std::vector<mo::NList32> symTab;
	std::vector<char> strPool;
	uint32_t nLocal = 0, iExtDef = 0, nExtDef = 0, iUndef = 0, nUndef = 0;
	const bool emitImplicitHeader = ctx.isExe && (ctx.findGlobalSym("__mh_execute_header") == kInvalidIdx);

	mediocre::runTasks({
		[&] {
			exports.reserve(extDefIdx.size() + (emitImplicitHeader ? 1 : 0));
			if (emitImplicitHeader) {
				mach_o::ExportsTrie::Export hdr;
				hdr.name = "__mh_execute_header";
				hdr.flags = mo::kExportFlagsKindRegular;
				hdr.offset = 0;
				hdr.other = 0;
				exports.push_back(hdr);
			}
			for (uint32_t gi : extDefIdx) {
				const GlobalSym& gs = ctx.gsyms[gi];
				const InputSection& is = ctx.sects[gs.sectIdx];
				mach_o::ExportsTrie::Export ex;
				ex.name = gs.name;
				ex.flags = mo::kExportFlagsKindRegular | (gs.isWeakDef ? mo::kExportFlagsWeakDef : 0);
				ex.offset = (is.outAddr + gs.value - ctx.imageBaseAddr) | (gs.isThumb ? 1u : 0u);
				ex.other = 0;
				exports.push_back(ex);
			}
			triePtr = std::make_unique<mach_o::ExportsTrie>(exports);
			exportBytes = triePtr->bytes(exportSize);
		},
		[&] {
			std::vector<uint32_t> fnAddrs;
			fnAddrs.reserve(extDefIdx.size());
			for (uint32_t gi : extDefIdx) {
				const GlobalSym& gs = ctx.gsyms[gi];
				const InputSection& is = ctx.sects[gs.sectIdx];
				if (is.isTextSect)
					fnAddrs.push_back(is.outAddr + gs.value);
			}
			for (const auto& obj : ctx.objs) {
				if (obj.isBitcode) continue;
				for (const auto& os : obj.syms) {
					if ((os.nType & mo::kNStab) != 0 || os.isExtern) continue;
					if ((os.nType & mo::kNType) != mo::kNSect || os.sectNum1 < 1 || os.sectNum1 > obj.sectCount) continue;
					uint32_t off = 0;
					uint32_t si = ctx.mapSymSect(obj, os.sectNum1, os.value, off);
					if (si == kInvalidIdx) continue;
					const InputSection& is = ctx.sects[si];
					if (!is.live || is.outSectIdx == kInvalidIdx) continue;
					if (is.isTextSect) {
						if (!os.name.empty() && os.name[0] != 'L' && os.name[0] != 'l')
							fnAddrs.push_back(is.outAddr + off);
					}
				}
			}
			std::sort(fnAddrs.begin(), fnAddrs.end());
			fnAddrs.erase(std::unique(fnAddrs.begin(), fnAddrs.end()), fnAddrs.end());
			fnStartBytes.reserve(fnAddrs.size() * 2 + 8);
			uint32_t prevAddr = ctx.textBaseAddr;
			for (uint32_t a : fnAddrs) {
				mo::appendULEB(fnStartBytes, a - prevAddr);
				prevAddr = a;
			}
			fnStartBytes.push_back(0);
			while (fnStartBytes.size() & 3u)
				fnStartBytes.push_back(0);
		},
		[&] {
			symTab.reserve(extDefIdx.size() + undefIdx.size() + 64);
			strPool.reserve((extDefIdx.size() + undefIdx.size()) * 16 + 128);
			strPool.push_back(' ');
			strPool.push_back('\0');
			auto addStr = [&](std::string_view s) -> uint32_t {
				if (s.empty())
					return 1u;
				uint32_t off = static_cast<uint32_t>(strPool.size());
				strPool.insert(strPool.end(), s.data(), s.data() + s.size());
				strPool.push_back('\0');
				return off;
			};
			for (const auto& obj : ctx.objs) {
				if (obj.isBitcode) continue;
				for (const auto& os : obj.syms) {
					if ((os.nType & mo::kNStab) != 0 || os.isExtern) continue;
					if ((os.nType & mo::kNType) != mo::kNSect || os.sectNum1 < 1 || os.sectNum1 > obj.sectCount) continue;
					uint32_t off = 0;
					uint32_t si = ctx.mapSymSect(obj, os.sectNum1, os.value, off);
					if (si == kInvalidIdx) continue;
					const InputSection& is = ctx.sects[si];
					if (!is.live || is.outSectIdx == kInvalidIdx) continue;
					if (!os.name.empty() && (os.name[0] == 'L' || os.name[0] == 'l')) continue;
					mo::NList32 nl{};
					nl.nStrx = addStr(os.name);
					nl.nType = mo::kNSect | (os.isPrivateExtern ? mo::kNPext : 0);
					nl.nSect = outSectNum1[is.outSectIdx];
					nl.nDesc = os.desc;
					nl.nValue = is.outAddr + off;
					symTab.push_back(nl);
				}
			}
			nLocal = static_cast<uint32_t>(symTab.size());
			iExtDef = nLocal;
			bool hdrEmitted = !emitImplicitHeader;
			for (uint32_t gi : extDefIdx) {
				GlobalSym& gs = ctx.gsyms[gi];
				if (!hdrEmitted && std::string_view("__mh_execute_header") < gs.name) {
					mo::NList32 hnl{};
					hnl.nStrx = addStr("__mh_execute_header");
					hnl.nType = mo::kNSect | mo::kNExt;
					hnl.nSect = 1;
					hnl.nDesc = 0x0010u; // REFERENCED_DYNAMICALLY
					hnl.nValue = ctx.textBaseAddr;
					symTab.push_back(hnl);
					hdrEmitted = true;
				}
				const InputSection& is = ctx.sects[gs.sectIdx];
				gs.outSymIdx = static_cast<uint32_t>(symTab.size());
				mo::NList32 nl{};
				nl.nStrx = addStr(gs.name);
				nl.nType = mo::kNSect | mo::kNExt;
				nl.nSect = outSectNum1[is.outSectIdx];
				nl.nDesc = (gs.isWeakDef ? mo::kNWeakDef : 0) | (gs.isThumb ? mo::kNThumbDef : 0);
				nl.nValue = is.outAddr + gs.value;
				symTab.push_back(nl);
			}
			if (!hdrEmitted) {
				mo::NList32 hnl{};
				hnl.nStrx = addStr("__mh_execute_header");
				hnl.nType = mo::kNSect | mo::kNExt;
				hnl.nSect = 1;
				hnl.nDesc = 0x0010u;
				hnl.nValue = ctx.textBaseAddr;
				symTab.push_back(hnl);
			}
			nExtDef = static_cast<uint32_t>(extDefIdx.size() + (emitImplicitHeader ? 1 : 0));
			iUndef = iExtDef + nExtDef;
			for (uint32_t gi : undefIdx) {
				GlobalSym& gs = ctx.gsyms[gi];
				gs.outSymIdx = static_cast<uint32_t>(symTab.size());
				mo::NList32 nl{};
				nl.nStrx = addStr(gs.name);
				nl.nType = mo::kNUndf | mo::kNExt;
				nl.nSect = 0;
				uint16_t ord = static_cast<uint16_t>(ctx.dylibs[gs.fileIdx].dylibOrdinal);
				nl.nDesc = static_cast<uint16_t>((ord << 8) | (gs.isWeakImport ? mo::kNWeakRef : 0));
				nl.nValue = 0;
				symTab.push_back(nl);
			}
			nUndef = static_cast<uint32_t>(undefIdx.size());
		}
	});
	const uint64_t tExp1 = tSort1;
	const uint64_t tSym1 = ts();

	// Indirect symbol table
	std::vector<uint32_t> indirectSyms;
	if (ctx.stubSectIdx != kInvalidIdx) {
		ctx.outSects[ctx.stubSectIdx].reserved1 = static_cast<uint32_t>(indirectSyms.size());
		for (const auto& se : ctx.stubs)
			indirectSyms.push_back(ctx.gsyms[se.globalSymIdx].outSymIdx);
	}
	if (ctx.nlPtrSectIdx != kInvalidIdx) {
		ctx.outSects[ctx.nlPtrSectIdx].reserved1 = static_cast<uint32_t>(indirectSyms.size());
		for (const auto& ne : ctx.nlps)
			indirectSyms.push_back(ne.isBinder ? mo::kIndirectSymLocal : ctx.gsyms[ne.globalSymIdx].outSymIdx);
	}
	if (ctx.laPtrSectIdx != kInvalidIdx) {
		ctx.outSects[ctx.laPtrSectIdx].reserved1 = static_cast<uint32_t>(indirectSyms.size());
		for (const auto& se : ctx.stubs)
			indirectSyms.push_back(ctx.gsyms[se.globalSymIdx].outSymIdx);
	}

	while (strPool.size() & 3u)
		strPool.push_back('\0');

	// Lay out __LINKEDIT payload offsets
	uint32_t leCur = linkeditFileOff;
	const uint32_t rebaseOff = leCur; leCur += static_cast<uint32_t>(rebaseBytes.size());
	const uint32_t bindOff = leCur; leCur += static_cast<uint32_t>(bindBytes.size());
	const uint32_t weakBindOff = leCur; leCur += static_cast<uint32_t>(weakBindBytes.size());
	const uint32_t lazyBindOff = leCur; leCur += static_cast<uint32_t>(lazyBindBytes.size());
	const uint32_t exportOff = leCur; leCur += static_cast<uint32_t>(exportSize);
	leCur = mo::alignUp(leCur, 4u);
	const uint32_t fnStartOff = leCur; leCur += static_cast<uint32_t>(fnStartBytes.size());
	const uint32_t symOff = leCur; leCur += static_cast<uint32_t>(symTab.size() * sizeof(mo::NList32));
	const uint32_t indirectOff = leCur; leCur += static_cast<uint32_t>(indirectSyms.size() * 4u);
	const uint32_t strOff = leCur; leCur += static_cast<uint32_t>(strPool.size());
	const uint32_t fileSize = leCur;
	const uint32_t linkeditFileSize = fileSize - linkeditFileOff;
	const uint32_t linkeditVmSize = mo::alignUp(linkeditFileSize, kSegAlign);

	// 4. Open output file via atomic temp + mmap.
	std::string tmpPath = ctx.outputPath + ".ld_XXXXXX";
	std::vector<char> tmpl(tmpPath.begin(), tmpPath.end());
	tmpl.push_back('\0');
	int fd = ::mkstemp(tmpl.data());
	if (fd < 0)
		return ctx.fail("cannot create temp output");
	if (::ftruncate(fd, fileSize) != 0) {
		::close(fd);
		::unlink(tmpl.data());
		return ctx.fail("ftruncate failed");
	}
	uint8_t* outBuf = static_cast<uint8_t*>(::mmap(nullptr, fileSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
	if (outBuf == MAP_FAILED) {
		::close(fd);
		::unlink(tmpl.data());
		return ctx.fail("mmap output failed");
	}

	// 5. Write Mach-O header & load commands.
	uint8_t* cp = outBuf + sizeof(mo::MachHeader);
	auto emitSeg = [&](const char* name, uint32_t vmAddr, uint32_t vmSize, uint32_t fOff, uint32_t fSz,
	                   uint32_t maxP, uint32_t initP, bool emitSects) {
		auto* sc = reinterpret_cast<mo::SegmentCommand*>(cp);
		std::memset(sc, 0, sizeof(*sc));
		sc->cmd = mo::kLCSegment;
		mo::fixupSegSectName(sc->segname, name);
		sc->vmaddr = vmAddr;
		sc->vmsize = vmSize;
		sc->fileoff = fOff;
		sc->filesize = fSz;
		sc->maxprot = maxP;
		sc->initprot = initP;
		uint32_t n = 0;
		auto* sp = reinterpret_cast<mo::Section32*>(cp + sizeof(mo::SegmentCommand));
		if (emitSects) {
			for (const auto& os : ctx.outSects) {
				if (os.segName != name)
					continue;
				auto& s = sp[n++];
				std::memset(&s, 0, sizeof(s));
				mo::fixupSegSectName(s.sectname, os.sectName.c_str());
				mo::fixupSegSectName(s.segname, os.segName.c_str());
				s.addr = os.vmAddr;
				s.size = os.size;
				s.offset = os.isZeroFill ? 0 : os.fileOff;
				s.align = os.alignExp;
				s.flags = os.flags;
				s.reserved1 = os.reserved1;
				s.reserved2 = os.reserved2;
			}
		}
		sc->nsects = n;
		sc->cmdsize = static_cast<uint32_t>(sizeof(mo::SegmentCommand) + n * sizeof(mo::Section32));
		cp += sc->cmdsize;
	};

	if (ctx.isExe)
		emitSeg("__PAGEZERO", 0, 0x4000u, 0, 0, 0, 0, false);
	emitSeg("__TEXT", ctx.textBaseAddr, textVmSize, 0, textFileSize,
	        mo::kVMProtRead | mo::kVMProtExecute, mo::kVMProtRead | mo::kVMProtExecute, true);
	emitSeg("__DATA", dataVmAddr, dataVmSize, dataFileOff, dataFileSize,
	        mo::kVMProtRead | mo::kVMProtWrite, mo::kVMProtRead | mo::kVMProtWrite, true);
	emitSeg("__LINKEDIT", linkeditVmAddr, linkeditVmSize, linkeditFileOff, linkeditFileSize,
	        mo::kVMProtRead, mo::kVMProtRead, false);

	if (ctx.isDylib) {
		uint32_t csz = mo::alignUp(sizeof(mo::DylibCommand) + static_cast<uint32_t>(ctx.installName.size()) + 1u, 4u);
		auto* dc = reinterpret_cast<mo::DylibCommand*>(cp);
		std::memset(dc, 0, csz);
		dc->cmd = mo::kLCIdDylib;
		dc->cmdsize = csz;
		dc->nameOffset = sizeof(mo::DylibCommand);
		dc->timestamp = 1;
		dc->currentVersion = ctx.opts->currentVersion32();
		dc->compatibilityVersion = ctx.opts->compatibilityVersion();
		std::memcpy(cp + sizeof(mo::DylibCommand), ctx.installName.c_str(), ctx.installName.size() + 1);
		cp += csz;
	}
	{
		auto* di = reinterpret_cast<mo::DyldInfoCommand*>(cp);
		di->cmd = mo::kLCDyldInfoOnly;
		di->cmdsize = sizeof(*di);
		di->rebaseOff = rebaseBytes.empty() ? 0 : rebaseOff;
		di->rebaseSize = static_cast<uint32_t>(rebaseBytes.size());
		di->bindOff = bindBytes.empty() ? 0 : bindOff;
		di->bindSize = static_cast<uint32_t>(bindBytes.size());
		di->weakBindOff = weakBindBytes.empty() ? 0 : weakBindOff;
		di->weakBindSize = static_cast<uint32_t>(weakBindBytes.size());
		di->lazyBindOff = lazyBindBytes.empty() ? 0 : lazyBindOff;
		di->lazyBindSize = static_cast<uint32_t>(lazyBindBytes.size());
		di->exportOff = exportSize == 0 ? 0 : exportOff;
		di->exportSize = static_cast<uint32_t>(exportSize);
		cp += sizeof(*di);
	}
	{
		auto* sc = reinterpret_cast<mo::SymtabCommand*>(cp);
		sc->cmd = mo::kLCSymtab;
		sc->cmdsize = sizeof(*sc);
		sc->symoff = symOff;
		sc->nsyms = static_cast<uint32_t>(symTab.size());
		sc->stroff = strOff;
		sc->strsize = static_cast<uint32_t>(strPool.size());
		cp += sizeof(*sc);
	}
	{
		auto* dc = reinterpret_cast<mo::DysymtabCommand*>(cp);
		std::memset(dc, 0, sizeof(*dc));
		dc->cmd = mo::kLCDysymtab;
		dc->cmdsize = sizeof(*dc);
		dc->ilocalsym = 0; dc->nlocalsym = nLocal;
		dc->iextdefsym = iExtDef; dc->nextdefsym = nExtDef;
		dc->iundefsym = iUndef; dc->nundefsym = nUndef;
		dc->indirectsymoff = indirectSyms.empty() ? 0 : indirectOff;
		dc->nindirectsyms = static_cast<uint32_t>(indirectSyms.size());
		cp += sizeof(*dc);
	}
	if (ctx.isExe) {
		const char* dyl = "/usr/lib/dyld";
		uint32_t csz = mo::alignUp(sizeof(mo::DylinkerCommand) + 16u, 4u);
		auto* dl = reinterpret_cast<mo::DylinkerCommand*>(cp);
		std::memset(dl, 0, csz);
		dl->cmd = mo::kLCLoadDylinker;
		dl->cmdsize = csz;
		dl->nameOffset = sizeof(mo::DylinkerCommand);
		std::memcpy(cp + sizeof(mo::DylinkerCommand), dyl, std::strlen(dyl) + 1);
		cp += csz;
	}
	uint32_t uuidCmdOff = 0;
	if (!ctx.noUUID) {
		uuidCmdOff = static_cast<uint32_t>(cp - outBuf) + 8u;
		auto* uc = reinterpret_cast<mo::UUIDCommand*>(cp);
		std::memset(uc, 0, sizeof(*uc));
		uc->cmd = mo::kLCUUID;
		uc->cmdsize = sizeof(*uc);
		cp += sizeof(*uc);
	}
	{
		auto* vm = reinterpret_cast<mo::VersionMinCommand*>(cp);
		vm->cmd = mo::kLCVersionMinIPhoneOS;
		vm->cmdsize = sizeof(*vm);
		vm->version = ctx.minOS;
		vm->sdk = ctx.sdkVersion;
		cp += sizeof(*vm);
	}
	{
		auto* sv = reinterpret_cast<mo::SourceVersionCommand*>(cp);
		sv->cmd = mo::kLCSourceVersion;
		sv->cmdsize = sizeof(*sv);
		sv->version = 0;
		cp += sizeof(*sv);
	}
	if (ctx.isExe) {
		const GlobalSym& es = ctx.gsyms[ctx.entrySymIdx];
		uint32_t entryAddr = (ctx.sects[es.sectIdx].outAddr + es.value) | (es.isThumb ? 1u : 0u);
		auto* ep = reinterpret_cast<mo::EntryPointCommand*>(cp);
		ep->cmd = mo::kLCMain;
		ep->cmdsize = sizeof(*ep);
		ep->entryoff = entryAddr - ctx.textBaseAddr;
		ep->stacksize = 0;
		cp += sizeof(*ep);
	}
	for (uint32_t di : ctx.usedDylibs) {
		const DylibFile& df = ctx.dylibs[di];
		uint32_t csz = mo::alignUp(sizeof(mo::DylibCommand) + static_cast<uint32_t>(df.installName.size()) + 1u, 4u);
		auto* dc = reinterpret_cast<mo::DylibCommand*>(cp);
		std::memset(dc, 0, csz);
		dc->cmd = df.forcedWeak ? mo::kLCLoadWeakDylib : mo::kLCLoadDylib;
		dc->cmdsize = csz;
		dc->nameOffset = sizeof(mo::DylibCommand);
		dc->timestamp = 2;
		dc->currentVersion = df.currentVersion;
		dc->compatibilityVersion = df.compatVersion;
		std::memcpy(cp + sizeof(mo::DylibCommand), df.installName.c_str(), df.installName.size() + 1);
		cp += csz;
	}
	{
		auto* fs = reinterpret_cast<mo::LinkeditDataCommand*>(cp);
		fs->cmd = mo::kLCFunctionStarts;
		fs->cmdsize = sizeof(*fs);
		fs->dataoff = fnStartOff;
		fs->datasize = static_cast<uint32_t>(fnStartBytes.size());
		cp += sizeof(*fs);
	}

	auto* mh = reinterpret_cast<mo::MachHeader*>(outBuf);
	mh->magic = mo::kMHMagic;
	mh->cputype = mo::kCPUTypeARM;
	mh->cpusubtype = mo::kCPUSubTypeARMv7;
	mh->filetype = ctx.isExe ? mo::kMHExecute : mo::kMHDylib;
	mh->ncmds = nCmds;
	mh->sizeofcmds = sizeofCmds;
	mh->flags = mo::kMHNoUndefs | mo::kMHDyLink | mo::kMHTwoLevel |
	            (hasWeakDefs ? (mo::kMHBindsToWeak | mo::kMHWeakDefines) : 0) |
	            (ctx.pie ? mo::kMHPie : 0) |
	            (ctx.isDylib ? mo::kMHNoReexportedDylibs : 0);

	// 6. Parallel copy input sections & apply raw ARMv7 Mach-O relocations directly!
	const uint64_t tRel0 = ts();
	std::atomic<bool> relocFailed{false};
	mediocre::parallelFor(ctx.sects.size(), [&](size_t si) {
		const InputSection& is = ctx.sects[si];
		if (!is.live || is.outSectIdx == kInvalidIdx || is.isZeroFill || is.size == 0)
			return;
		const OutputSection& os = ctx.outSects[is.outSectIdx];
		const ObjFile& obj = ctx.objs[is.fileIdx];
		uint8_t* dst = outBuf + os.fileOff + is.outOffset;
		std::memcpy(dst, obj.map.data + is.fileOffset, is.size);

		if (is.nRelocs == 0)
			return;
		auto findIsland = [&](uint32_t targetAddr, bool targetThumb, bool callerThumb) -> uint32_t {
			if (!needIslandPass)
				return kInvalidIdx;
			uint64_t fkey = (static_cast<uint64_t>(targetAddr) << 2) |
			                (targetThumb ? 2ULL : 0ULL) |
			                (callerThumb ? 1ULL : 0ULL);
			auto it = islandMap.find(fkey);
			if (it != islandMap.end())
				return ctx.islands[it->second].islandAddr;
			return kInvalidIdx;
		};
		const auto* rels = ctx.relocsOf(is);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			if (ri.isScattered()) {
				uint8_t rt = ri.sType();
				uint32_t rOff = ri.sAddress();
				uint32_t pcAddr = is.outAddr + rOff;
				if (rt == mo::kArmRelocHalfSectDiff) {
					if (r + 1 >= is.nRelocs) { relocFailed = true; return; }
					const auto& pair = rels[++r];
					uint32_t otherHalf = pair.sAddress() & 0xFFFFu;
					uint32_t sA = kInvalidIdx, oA = 0, sB = kInvalidIdx, oB = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA) ||
					    !ctx.resolveInputAddr(obj, 0, pair.sValue(), sB, oB)) {
						relocFailed = true; return;
					}
					uint32_t addrA = ctx.sects[sA].outAddr + oA;
					uint32_t addrB = ctx.sects[sB].outAddr + oB;
					uint8_t len = ri.sLength();
					bool isMovt = (len & 1u) != 0;
					bool isThumb = (len & 2u) != 0;
					uint16_t curImm = isThumb
						? mo::decodeThumbMovImm(mo::readU16(dst + rOff), mo::readU16(dst + rOff + 2))
						: mo::decodeArmMovImm(mo::readU32(dst + rOff));
					uint32_t origExpr = isMovt
						? ((static_cast<uint32_t>(curImm) << 16) | otherHalf)
						: ((otherHalf << 16) | curImm);
					uint32_t origBase = ri.sValue() - pair.sValue();
					int32_t addend = static_cast<int32_t>(origExpr - origBase);
					uint32_t val = static_cast<uint32_t>(static_cast<int32_t>(addrA - addrB) + addend);
					uint16_t imm = isMovt ? static_cast<uint16_t>(val >> 16) : static_cast<uint16_t>(val & 0xFFFFu);
					if (isThumb) mo::encodeThumbMovImm(dst + rOff, imm);
					else mo::encodeArmMovImm(dst + rOff, imm);
				} else if (rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) {
					if (r + 1 >= is.nRelocs) { relocFailed = true; return; }
					const auto& pair = rels[++r];
					uint32_t sA = kInvalidIdx, oA = 0, sB = kInvalidIdx, oB = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA) ||
					    !ctx.resolveInputAddr(obj, 0, pair.sValue(), sB, oB)) {
						relocFailed = true; return;
					}
					uint32_t cur = mo::readU32(dst + rOff);
					int32_t addend = static_cast<int32_t>(cur - (ri.sValue() - pair.sValue()));
					uint32_t val = static_cast<uint32_t>(static_cast<int32_t>((ctx.sects[sA].outAddr + oA) - (ctx.sects[sB].outAddr + oB)) + addend);
					mo::writeU32(dst + rOff, val);
				} else if (rt == mo::kArmRelocVanilla) {
					uint32_t sA = kInvalidIdx, oA = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA)) { relocFailed = true; return; }
					uint32_t cur = mo::readU32(dst + rOff);
					mo::writeU32(dst + rOff, (ctx.sects[sA].outAddr + oA) + (cur - ri.sValue()));
				} else if (rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch) {
					uint32_t sA = kInvalidIdx, oA = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA)) { relocFailed = true; return; }
					uint32_t tgt = ctx.sects[sA].outAddr + oA;
					bool isThumbTarget = (ctx.sects[sA].flags & mo::kSAttrPureInstructions) != 0;
					if (!mo::encodeThumbBranch22(dst + rOff, pcAddr, tgt, isThumbTarget)) {
						uint32_t isl = findIsland(tgt, isThumbTarget, true);
						if (isl == kInvalidIdx || !mo::encodeThumbBranch22(dst + rOff, pcAddr, isl, true)) {
							relocFailed = true; return;
						}
					}
				} else if (rt == mo::kArmRelocBR24) {
					uint32_t sA = kInvalidIdx, oA = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA)) { relocFailed = true; return; }
					uint32_t tgt = ctx.sects[sA].outAddr + oA;
					bool isBL = (mo::readU32(dst + rOff) & 0x0F000000u) == 0x0B000000u;
					if (!mo::encodeArmBranch24(dst + rOff, pcAddr, tgt, false, isBL)) {
						uint32_t isl = findIsland(tgt, false, false);
						if (isl == kInvalidIdx || !mo::encodeArmBranch24(dst + rOff, pcAddr, isl, false, isBL)) {
							relocFailed = true; return;
						}
					}
				}
				continue;
			}

			uint8_t rt = ri.type();
			if (rt == mo::kArmRelocPair)
				continue;
			uint32_t rOff = static_cast<uint32_t>(ri.rAddress);
			uint32_t pcAddr = is.outAddr + rOff;
			uint32_t targetAddr = 0;
			bool targetThumb = false;
			bool resolved = false;

			if (ri.isExtern()) {
				uint32_t sn = ri.symNum();
				if (sn >= obj.syms.size() || obj.syms[sn].globalSymIdx == kInvalidIdx) { relocFailed = true; return; }
				const GlobalSym& gs = ctx.gsyms[obj.syms[sn].globalSymIdx];
				if (gs.kind == SymDylib) {
					if (rt == mo::kArmRelocBR24 || rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch) {
						targetAddr = ctx.stubs[gs.stubIdx].stubAddr;
						targetThumb = false; // __picsymbolstub4 is ARM code
						resolved = true;
					} else if (rt == mo::kArmRelocVanilla) {
						mo::writeU32(dst + rOff, 0);
						continue;
					}
				} else if (gs.kind == SymDefined) {
					targetAddr = ctx.sects[gs.sectIdx].outAddr + gs.value;
					targetThumb = gs.isThumb;
					resolved = true;
				} else if (gs.kind == SymAbsolute) {
					targetAddr = gs.value;
					resolved = true;
				}
			} else {
				uint32_t sectNum1 = ri.symNum();
				if (sectNum1 >= 1 && sectNum1 <= obj.sectCount) {
					if (rt == mo::kArmRelocVanilla) {
						uint32_t cur = mo::readU32(dst + rOff);
						uint32_t tSect = kInvalidIdx, tOff = 0;
						if (!ctx.resolveInputAddr(obj, sectNum1, cur, tSect, tOff)) { relocFailed = true; return; }
						mo::writeU32(dst + rOff, ctx.sects[tSect].outAddr + tOff);
						continue;
					}
					if (rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch) {
						uint16_t hw1 = mo::readU16(dst + rOff);
						uint16_t hw2 = mo::readU16(dst + rOff + 2);
						uint32_t S = (hw1 >> 10) & 1u;
						uint32_t J1 = (hw2 >> 13) & 1u;
						uint32_t J2 = (hw2 >> 11) & 1u;
						uint32_t I1 = (~(J1 ^ S)) & 1u;
						uint32_t I2 = (~(J2 ^ S)) & 1u;
						int32_t imm = static_cast<int32_t>((S << 24) | (I1 << 23) | (I2 << 22) | ((hw1 & 0x3FFu) << 12) | ((hw2 & 0x7FFu) << 1));
						if (S) imm |= ~0x01FFFFFF;
						uint32_t origTarget = (is.origAddr + rOff + 4u) + static_cast<uint32_t>(imm);
						uint32_t tSect = kInvalidIdx, tOff = 0;
						if (!ctx.resolveInputAddr(obj, sectNum1, origTarget, tSect, tOff)) { relocFailed = true; return; }
						targetAddr = ctx.sects[tSect].outAddr + tOff;
						targetThumb = true;
						resolved = true;
					} else if (rt == mo::kArmRelocBR24) {
						uint32_t insn = mo::readU32(dst + rOff);
						int32_t disp = static_cast<int32_t>((insn & 0x00FFFFFFu) << 2);
						if (disp & 0x02000000) disp |= ~0x03FFFFFF;
						bool isBLX = (insn & 0xFE000000u) == 0xFA000000u;
						if (isBLX) disp |= static_cast<int32_t>((insn >> 23) & 2u);
						uint32_t origTarget = (is.origAddr + rOff + 8u) + static_cast<uint32_t>(disp);
						uint32_t tSect = kInvalidIdx, tOff = 0;
						if (!ctx.resolveInputAddr(obj, sectNum1, origTarget, tSect, tOff)) { relocFailed = true; return; }
						targetAddr = ctx.sects[tSect].outAddr + tOff;
						targetThumb = isBLX;
						resolved = true;
					} else {
						const InputSection& ts = ctx.sects[obj.globalSectBase + (sectNum1 - 1)];
						targetAddr = ts.outAddr;
					}
				}
			}
			if (!resolved) { relocFailed = true; return; }

			if (rt == mo::kArmRelocVanilla) {
				uint32_t cur = mo::readU32(dst + rOff);
				mo::writeU32(dst + rOff, targetAddr + cur);
			} else if (rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch) {
				if (!mo::encodeThumbBranch22(dst + rOff, pcAddr, targetAddr, targetThumb)) {
					uint32_t isl = findIsland(targetAddr, targetThumb, true);
					if (isl == kInvalidIdx || !mo::encodeThumbBranch22(dst + rOff, pcAddr, isl, true)) {
						relocFailed = true; return;
					}
				}
			} else if (rt == mo::kArmRelocBR24) {
				uint32_t insn = mo::readU32(dst + rOff);
				bool isBL = (insn & 0x0F000000u) == 0x0B000000u;
				if (!mo::encodeArmBranch24(dst + rOff, pcAddr, targetAddr, targetThumb, isBL)) {
					uint32_t isl = findIsland(targetAddr, targetThumb, false);
					if (isl == kInvalidIdx || !mo::encodeArmBranch24(dst + rOff, pcAddr, isl, false, isBL)) {
						relocFailed = true; return;
					}
				}
			} else if (rt == mo::kArmRelocHalf) {
				uint8_t len = ri.length();
				bool isMovt = (len & 1u) != 0;
				bool isThumb = (len & 2u) != 0;
				uint16_t imm = isMovt ? static_cast<uint16_t>(targetAddr >> 16) : static_cast<uint16_t>(targetAddr & 0xFFFFu);
				if (isThumb) mo::encodeThumbMovImm(dst + rOff, imm);
				else mo::encodeArmMovImm(dst + rOff, imm);
			}
		}
	});

	if (relocFailed.load()) {
		::munmap(outBuf, fileSize);
		::close(fd);
		::unlink(tmpl.data());
		return ctx.fail("relocation out of range or unsupported (fallback to ld64)");
	}

	const uint64_t tRel1 = ts();
	// 7. Emit synthetic stubs, stub helper, lazy pointers, NLPs, ObjC imageinfo.
	if (ctx.stubSectIdx != kInvalidIdx) {
		uint8_t* sBase = outBuf + ctx.outSects[ctx.stubSectIdx].fileOff;
		uint8_t* hBase = outBuf + ctx.outSects[ctx.stubHelperSectIdx].fileOff;
		uint8_t* lBase = outBuf + ctx.outSects[ctx.laPtrSectIdx].fileOff;
		uint8_t* nBase = outBuf + ctx.outSects[ctx.nlPtrSectIdx].fileOff;

		// __stub_helper binder header (36 bytes)
		mo::writeU32(hBase +  0, 0xE52DC004u); // str ip, [sp, #-4]!
		mo::writeU32(hBase +  4, 0xE59FC010u); // ldr ip, L1
		mo::writeU32(hBase +  8, 0xE08FC00Cu); // add ip, pc, ip
		mo::writeU32(hBase + 12, 0xE52DC004u); // str ip, [sp, #-4]!
		mo::writeU32(hBase + 16, 0xE59FC008u); // ldr ip, L2
		mo::writeU32(hBase + 20, 0xE08FC00Cu); // add ip, pc, ip
		mo::writeU32(hBase + 24, 0xE59CF000u); // ldr pc, [ip]
		mo::writeU32(hBase + 28, ctx.dyldPrivateAddr - (ctx.stubHelperHdrAddr + 16u));
		mo::writeU32(hBase + 32, ctx.nlps[0].nlpAddr - (ctx.stubHelperHdrAddr + 28u));

		for (size_t i = 0; i < ctx.stubs.size(); ++i) {
			const StubEntry& se = ctx.stubs[i];
			uint8_t* sp = sBase + i * 16u;
			mo::writeU32(sp +  0, 0xE59FC004u); // ldr ip, [pc, #4]
			mo::writeU32(sp +  4, 0xE08FC00Cu); // add ip, pc, ip
			mo::writeU32(sp +  8, 0xE59CF000u); // ldr pc, [ip]
			mo::writeU32(sp + 12, se.lazyPtrAddr - (se.stubAddr + 12u));

			uint8_t* hp = hBase + 36u + i * 12u;
			mo::writeU32(hp + 0, 0xE59FC000u); // ldr ip, [pc, #0]
			mo::encodeArmBranch24(hp + 4, se.helperAddr + 4u, ctx.stubHelperHdrAddr, false, false);
			mo::writeU32(hp + 4, 0xEA000000u | (mo::readU32(hp + 4) & 0x00FFFFFFu));
			mo::writeU32(hp + 8, se.lazyInfoOff);

			mo::writeU32(lBase + i * 4u, se.helperAddr);
		}
		for (size_t i = 0; i < ctx.nlps.size(); ++i)
			mo::writeU32(nBase + i * 4u, 0);
	}
	if (needIslandPass && !ctx.islands.empty()) {
		uint8_t* iBase = outBuf + ctx.outSects[textOutSectIdx].fileOff + islandPoolOffInText;
		for (size_t i = 0; i < ctx.islands.size(); ++i) {
			const IslandEntry& ie = ctx.islands[i];
			uint8_t* ip = iBase + i * 16u;
			const uint32_t tgt = ie.targetAddr | (ie.targetIsThumb ? 1u : 0u);
			if (ie.callerIsThumb) {
				// Thumb-1/2 interworking trampoline (matches ld64 Thumb1toThumbBranchIslandAtom).
				mo::writeU16(ip +  0, 0x4684u); // mov ip, r0
				mo::writeU16(ip +  2, 0x4802u); // ldr r0, [pc, #8]
				mo::writeU16(ip +  4, 0x4478u); // add r0, pc
				mo::writeU16(ip +  6, 0xB401u); // push {r0}
				mo::writeU16(ip +  8, 0x4660u); // mov r0, ip
				mo::writeU16(ip + 10, 0xBD00u); // pop {pc}
				mo::writeU32(ip + 12, tgt - (ie.islandAddr + 8u));
			} else {
				// ARM interworking trampoline (clobbers only ip).
				mo::writeU32(ip +  0, 0xE59FC004u); // ldr ip, [pc, #4]
				mo::writeU32(ip +  4, 0xE08FC00Cu); // add ip, pc, ip
				mo::writeU32(ip +  8, 0xE12FFF1Cu); // bx  ip
				mo::writeU32(ip + 12, tgt - (ie.islandAddr + 12u));
			}
		}
	}
	if (unwindSectIdx != kInvalidIdx && !unwindRecs.empty()) {
		emitUnwindInfo(outBuf + ctx.outSects[unwindSectIdx].fileOff, ctx.imageBaseAddr, unwindRecs, unwindPersNlpAddrs);
	}
	if (objcImgSectIdx != kInvalidIdx) {
		uint8_t* op = outBuf + ctx.outSects[objcImgSectIdx].fileOff;
		mo::writeU32(op + 0, 0);
		mo::writeU32(op + 4, ctx.objcImageInfoFlags);
	}

	// 8. Emit __LINKEDIT payloads.
	if (!rebaseBytes.empty()) std::memcpy(outBuf + rebaseOff, rebaseBytes.data(), rebaseBytes.size());
	if (!bindBytes.empty()) std::memcpy(outBuf + bindOff, bindBytes.data(), bindBytes.size());
	if (!weakBindBytes.empty()) std::memcpy(outBuf + weakBindOff, weakBindBytes.data(), weakBindBytes.size());
	if (!lazyBindBytes.empty()) std::memcpy(outBuf + lazyBindOff, lazyBindBytes.data(), lazyBindBytes.size());
	if (exportSize > 0) std::memcpy(outBuf + exportOff, exportBytes, exportSize);
	if (!fnStartBytes.empty()) std::memcpy(outBuf + fnStartOff, fnStartBytes.data(), fnStartBytes.size());
	if (!symTab.empty()) std::memcpy(outBuf + symOff, symTab.data(), symTab.size() * sizeof(mo::NList32));
	if (!indirectSyms.empty()) std::memcpy(outBuf + indirectOff, indirectSyms.data(), indirectSyms.size() * 4u);
	if (!strPool.empty()) std::memcpy(outBuf + strOff, strPool.data(), strPool.size());

	const uint64_t tUuid0 = ts();
	// 9. Compute parallel content SHA-256 UUID (128 KiB chunks across all cores).
	if (!ctx.noUUID && uuidCmdOff != 0) {
		constexpr size_t kHashChunk = 128 * 1024;
		uint8_t digest[SHA256_DIGEST_SIZE];
		if (fileSize >= kHashChunk * 2 && mediocre::effectiveThreads() > 1) {
			const size_t nChunks = (fileSize + kHashChunk - 1) / kHashChunk;
			std::vector<uint8_t> chunkDigests(nChunks * SHA256_DIGEST_SIZE);
			mediocre::parallelFor(nChunks, [&](size_t ci) {
				const size_t off = ci * kHashChunk;
				const size_t len = std::min<size_t>(kHashChunk, fileSize - off);
				SHA256_CTX c;
				SHA256_Init(&c);
				SHA256_Update(&c, outBuf + off, len);
				SHA256_Final(&c, chunkDigests.data() + ci * SHA256_DIGEST_SIZE);
			});
			SHA256_CTX sha;
			SHA256_Init(&sha);
			SHA256_Update(&sha, chunkDigests.data(), chunkDigests.size());
			SHA256_Final(&sha, digest);
		} else {
			SHA256_CTX sha;
			SHA256_Init(&sha);
			SHA256_Update(&sha, outBuf, fileSize);
			SHA256_Final(&sha, digest);
		}
		digest[6] = (digest[6] & 0x0Fu) | 0x30u;
		digest[8] = (digest[8] & 0x3Fu) | 0x80u;
		std::memcpy(outBuf + uuidCmdOff, digest, 16);
	}
	const uint64_t tUuid1 = ts();

	::munmap(outBuf, fileSize);
	::close(fd);
	mode_t perms = ctx.isExe ? 0755 : 0755;
	::chmod(tmpl.data(), perms);
	if (::rename(tmpl.data(), ctx.outputPath.c_str()) != 0) {
		::unlink(tmpl.data());
		return ctx.fail("rename output failed");
	}

	if (ctx.printStats) {
		uint64_t tEnd = mediocre::nowNs();
		std::fprintf(stderr, "  [fast] write=%.2fms (sort=%.2fms par_le=%.2fms copy+reloc=%.2fms sha256=%.2fms close=%.2fms) out=%u B reb=%zu\n",
		             (tEnd - tStart) / 1e6,
		             (tSort1 - tDyld0) / 1e6,
		             (tSym1 - tExp1) / 1e6,
		             (tRel1 - tRel0) / 1e6,
		             (tUuid1 - tUuid0) / 1e6,
		             (tEnd - tUuid1) / 1e6,
		             fileSize, rebaseBytes.size());
	}
	return true;
}

static bool writeRelocatable(Context& ctx) {
	const uint64_t tStart = ctx.printStats ? mediocre::nowNs() : 0;

	// Group all live non-debug sections by (segName, sectName).
	ctx.outSects.clear();
	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		InputSection& is = ctx.sects[si];
		if (!is.live || is.isDebug || is.isCompactUnwind)
			continue;
		uint32_t oi = getOrCreateOutSect(ctx, is.segName, is.sectName, is.flags, is.alignExp, is.isZeroFill, false);
		is.outSectIdx = oi;
		ctx.outSects[oi].inputSects.push_back(si);
	}

	// Assign merged vmaddr / offset starting from 0x0 (standard MH_OBJECT layout).
	uint32_t curAddr = 0;
	for (uint32_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		OutputSection& os = ctx.outSects[oi];
		curAddr = mo::alignUp(curAddr, mo::alignPow2(os.alignExp));
		os.vmAddr = curAddr;
		uint32_t off = 0;
		for (uint32_t si : os.inputSects) {
			InputSection& is = ctx.sects[si];
			off = mo::alignUp(off, mo::alignPow2(is.alignExp));
			is.outOffset = off;
			is.outAddr = os.vmAddr + off;
			off += is.size;
		}
		os.size = off;
		curAddr += os.size;
	}

	// Build output symbol table & string pool.
	std::vector<mo::NList32> symTab;
	std::vector<char> strPool;
	symTab.reserve(ctx.gsyms.size() + 64);
	strPool.reserve(ctx.gsyms.size() * 16 + 128);
	strPool.push_back(' ');
	strPool.push_back('\0');
	auto addStr = [&](std::string_view s) -> uint32_t {
		if (s.empty())
			return 1u;
		uint32_t off = static_cast<uint32_t>(strPool.size());
		strPool.insert(strPool.end(), s.data(), s.data() + s.size());
		strPool.push_back('\0');
		return off;
	};

	std::vector<uint32_t> extDefIdx, undefIdx;
	extDefIdx.reserve(ctx.gsyms.size());
	for (uint32_t gi = 0; gi < ctx.gsyms.size(); ++gi) {
		const GlobalSym& gs = ctx.gsyms[gi];
		if (gs.kind == SymDefined || gs.kind == SymTentative || gs.kind == SymAbsolute)
			extDefIdx.push_back(gi);
		else if (gs.kind == SymUndef)
			undefIdx.push_back(gi);
	}
	auto cmpG = [&](uint32_t a, uint32_t b) { return ctx.gsyms[a].name < ctx.gsyms[b].name; };
	std::sort(extDefIdx.begin(), extDefIdx.end(), cmpG);
	std::sort(undefIdx.begin(), undefIdx.end(), cmpG);

	// Locals
	for (const auto& obj : ctx.objs) {
		if (obj.isBitcode) continue;
		for (const auto& os : obj.syms) {
			if ((os.nType & mo::kNStab) != 0 || os.isExtern) continue;
			if ((os.nType & mo::kNType) != mo::kNSect || os.sectNum1 < 1 || os.sectNum1 > obj.sectCount) continue;
			uint32_t off = 0;
			uint32_t si = ctx.mapSymSect(obj, os.sectNum1, os.value, off);
			if (si == kInvalidIdx || !ctx.sects[si].live || ctx.sects[si].outSectIdx == kInvalidIdx) continue;
			if (!os.name.empty() && (os.name[0] == 'L' || os.name[0] == 'l')) continue;
			mo::NList32 nl{};
			nl.nStrx = addStr(os.name);
			nl.nType = mo::kNSect | (os.isPrivateExtern ? mo::kNPext : 0);
			nl.nSect = static_cast<uint8_t>(ctx.sects[si].outSectIdx + 1u);
			nl.nDesc = os.desc;
			nl.nValue = ctx.sects[si].outAddr + off;
			symTab.push_back(nl);
		}
	}
	const uint32_t nLocal = static_cast<uint32_t>(symTab.size());
	const uint32_t iExtDef = nLocal;

	for (uint32_t gi : extDefIdx) {
		GlobalSym& gs = ctx.gsyms[gi];
		gs.outSymIdx = static_cast<uint32_t>(symTab.size());
		mo::NList32 nl{};
		nl.nStrx = addStr(gs.name);
		if (gs.kind == SymDefined) {
			const InputSection& is = ctx.sects[gs.sectIdx];
			nl.nType = mo::kNSect | mo::kNExt | (gs.isPrivateExtern ? mo::kNPext : 0);
			nl.nSect = static_cast<uint8_t>(is.outSectIdx + 1u);
			nl.nDesc = (gs.isWeakDef ? mo::kNWeakDef : 0) | (gs.isThumb ? mo::kNThumbDef : 0);
			nl.nValue = is.outAddr + gs.value;
		} else if (gs.kind == SymAbsolute) {
			nl.nType = mo::kNAbs | mo::kNExt | (gs.isPrivateExtern ? mo::kNPext : 0);
			nl.nValue = gs.value;
		} else {
			nl.nType = mo::kNUndf | mo::kNExt;
			nl.nValue = gs.value;
		}
		symTab.push_back(nl);
	}
	const uint32_t nExtDef = static_cast<uint32_t>(extDefIdx.size());
	const uint32_t iUndef = iExtDef + nExtDef;

	for (uint32_t gi : undefIdx) {
		GlobalSym& gs = ctx.gsyms[gi];
		gs.outSymIdx = static_cast<uint32_t>(symTab.size());
		mo::NList32 nl{};
		nl.nStrx = addStr(gs.name);
		nl.nType = mo::kNUndf | mo::kNExt;
		nl.nDesc = gs.isWeakImport ? mo::kNWeakRef : 0;
		symTab.push_back(nl);
	}
	const uint32_t nUndef = static_cast<uint32_t>(undefIdx.size());
	while (strPool.size() & 3u)
		strPool.push_back('\0');

	// Header + single LC_SEGMENT + LC_VERSION_MIN_IPHONEOS + LC_SYMTAB + LC_DYSYMTAB
	const uint32_t segCmdSize = static_cast<uint32_t>(sizeof(mo::SegmentCommand) + ctx.outSects.size() * sizeof(mo::Section32));
	const uint32_t nCmds = 4u;
	const uint32_t sizeofCmds = segCmdSize + sizeof(mo::VersionMinCommand) + sizeof(mo::SymtabCommand) + sizeof(mo::DysymtabCommand);
	uint32_t dataOff = mo::alignUp(static_cast<uint32_t>(sizeof(mo::MachHeader)) + sizeofCmds, 4u);

	for (auto& os : ctx.outSects) {
		dataOff = mo::alignUp(dataOff, mo::alignPow2(os.alignExp));
		os.fileOff = os.isZeroFill ? 0 : dataOff;
		if (!os.isZeroFill)
			dataOff += os.size;
	}
	dataOff = mo::alignUp(dataOff, 4u);

	// Emit raw relocations per output section in parallel!
	std::vector<std::vector<mo::RelocInfo>> outRelocs(ctx.outSects.size());
	std::atomic<bool> failed{false};
	mediocre::parallelFor(ctx.outSects.size(), [&](size_t oi) {
		const OutputSection& os = ctx.outSects[oi];
		size_t totalR = 0;
		for (uint32_t si : os.inputSects)
			totalR += ctx.sects[si].nRelocs;
		auto& dst = outRelocs[oi];
		dst.reserve(totalR);
		for (uint32_t si : os.inputSects) {
			const InputSection& is = ctx.sects[si];
			if (is.nRelocs == 0)
				continue;
			const ObjFile& obj = ctx.objs[is.fileIdx];
			const auto* rels = ctx.relocsOf(is);
			for (uint32_t r = 0; r < is.nRelocs; ++r) {
				mo::RelocInfo ri = rels[r];
				if (ri.isScattered()) {
					uint8_t rt = ri.sType();
					uint32_t newOff = ri.sAddress() + is.outOffset;
					uint32_t sA = kInvalidIdx, oA = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA)) { failed = true; return; }
					uint32_t newValA = ctx.sects[sA].outAddr + oA;
					ri.rAddress = static_cast<int32_t>((static_cast<uint32_t>(ri.rAddress) & 0xFF000000u) | (newOff & 0x00FFFFFFu));
					ri.rInfo = newValA;
					dst.push_back(ri);
					if ((rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) && r + 1 < is.nRelocs) {
						mo::RelocInfo pr = rels[++r];
						uint32_t sB = kInvalidIdx, oB = 0;
						if (!ctx.resolveInputAddr(obj, 0, pr.sValue(), sB, oB)) { failed = true; return; }
						pr.rInfo = ctx.sects[sB].outAddr + oB;
						dst.push_back(pr);
					}
				} else {
					ri.rAddress = static_cast<int32_t>(static_cast<uint32_t>(ri.rAddress) + is.outOffset);
					if (ri.isExtern()) {
						uint32_t sn = ri.symNum();
						if (sn >= obj.syms.size() || obj.syms[sn].globalSymIdx == kInvalidIdx) { failed = true; return; }
						uint32_t outIdx = ctx.gsyms[obj.syms[sn].globalSymIdx].outSymIdx;
						if (outIdx == kInvalidIdx) { failed = true; return; }
						ri.rInfo = (ri.rInfo & 0xFF000000u) | (outIdx & 0x00FFFFFFu);
					} else {
						uint32_t sn1 = ri.symNum();
						if (sn1 < 1 || sn1 > obj.sectCount) { failed = true; return; }
						const InputSection& ts = ctx.sects[obj.globalSectBase + (sn1 - 1)];
						uint32_t outSect1 = ts.outSectIdx + 1u;
						ri.rInfo = (ri.rInfo & 0xFF000000u) | (outSect1 & 0x00FFFFFFu);
					}
					dst.push_back(ri);
				}
			}
		}
	});
	if (failed.load())
		return ctx.fail("relocatable rewrite unsupported reloc");

	const uint32_t relocBaseOff = dataOff;
	std::vector<uint32_t> sectRelOff(ctx.outSects.size(), 0);
	for (size_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		sectRelOff[oi] = outRelocs[oi].empty() ? 0 : dataOff;
		dataOff += static_cast<uint32_t>(outRelocs[oi].size() * sizeof(mo::RelocInfo));
	}
	const uint32_t symOff = dataOff; dataOff += static_cast<uint32_t>(symTab.size() * sizeof(mo::NList32));
	const uint32_t strOff = dataOff; dataOff += static_cast<uint32_t>(strPool.size());
	const uint32_t fileSize = dataOff;

	std::string tmpPath = ctx.outputPath + ".ld_XXXXXX";
	std::vector<char> tmpl(tmpPath.begin(), tmpPath.end());
	tmpl.push_back('\0');
	int fd = ::mkstemp(tmpl.data());
	if (fd < 0 || ::ftruncate(fd, fileSize) != 0) {
		if (fd >= 0) ::close(fd);
		::unlink(tmpl.data());
		return ctx.fail("cannot create -r output");
	}
	uint8_t* outBuf = static_cast<uint8_t*>(::mmap(nullptr, fileSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
	if (outBuf == MAP_FAILED) {
		::close(fd);
		::unlink(tmpl.data());
		return ctx.fail("mmap -r output failed");
	}

	auto* mh = reinterpret_cast<mo::MachHeader*>(outBuf);
	mh->magic = mo::kMHMagic;
	mh->cputype = mo::kCPUTypeARM;
	mh->cpusubtype = mo::kCPUSubTypeARMv7;
	mh->filetype = mo::kMHObject;
	mh->ncmds = nCmds;
	mh->sizeofcmds = sizeofCmds;
	mh->flags = mo::kMHSubsectionsViaSymbols;

	uint8_t* cp = outBuf + sizeof(mo::MachHeader);
	auto* sc = reinterpret_cast<mo::SegmentCommand*>(cp);
	std::memset(sc, 0, sizeof(*sc));
	sc->cmd = mo::kLCSegment;
	sc->cmdsize = segCmdSize;
	sc->vmaddr = 0;
	sc->vmsize = curAddr;
	sc->fileoff = mo::alignUp(static_cast<uint32_t>(sizeof(mo::MachHeader)) + sizeofCmds, 4u);
	sc->filesize = relocBaseOff - sc->fileoff;
	sc->maxprot = mo::kVMProtRead | mo::kVMProtWrite | mo::kVMProtExecute;
	sc->initprot = sc->maxprot;
	sc->nsects = static_cast<uint32_t>(ctx.outSects.size());
	auto* sp = reinterpret_cast<mo::Section32*>(cp + sizeof(mo::SegmentCommand));
	for (size_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		const auto& os = ctx.outSects[oi];
		auto& s = sp[oi];
		std::memset(&s, 0, sizeof(s));
		mo::fixupSegSectName(s.sectname, os.sectName.c_str());
		mo::fixupSegSectName(s.segname, os.segName.c_str());
		s.addr = os.vmAddr;
		s.size = os.size;
		s.offset = os.fileOff;
		s.align = os.alignExp;
		s.reloff = sectRelOff[oi];
		s.nreloc = static_cast<uint32_t>(outRelocs[oi].size());
		s.flags = os.flags;
	}
	cp += segCmdSize;

	auto* vm = reinterpret_cast<mo::VersionMinCommand*>(cp);
	vm->cmd = mo::kLCVersionMinIPhoneOS;
	vm->cmdsize = sizeof(*vm);
	vm->version = ctx.minOS;
	vm->sdk = ctx.sdkVersion;
	cp += sizeof(*vm);

	auto* syc = reinterpret_cast<mo::SymtabCommand*>(cp);
	syc->cmd = mo::kLCSymtab;
	syc->cmdsize = sizeof(*syc);
	syc->symoff = symOff;
	syc->nsyms = static_cast<uint32_t>(symTab.size());
	syc->stroff = strOff;
	syc->strsize = static_cast<uint32_t>(strPool.size());
	cp += sizeof(*syc);

	auto* dyc = reinterpret_cast<mo::DysymtabCommand*>(cp);
	std::memset(dyc, 0, sizeof(*dyc));
	dyc->cmd = mo::kLCDysymtab;
	dyc->cmdsize = sizeof(*dyc);
	dyc->ilocalsym = 0; dyc->nlocalsym = nLocal;
	dyc->iextdefsym = iExtDef; dyc->nextdefsym = nExtDef;
	dyc->iundefsym = iUndef; dyc->nundefsym = nUndef;

	// Parallel copy sections + patch local offsets/scattered expressions + write relocs.
	mediocre::parallelFor(ctx.sects.size(), [&](size_t si) {
		const InputSection& is = ctx.sects[si];
		if (!is.live || is.outSectIdx == kInvalidIdx || is.isZeroFill || is.size == 0)
			return;
		const OutputSection& os = ctx.outSects[is.outSectIdx];
		const ObjFile& obj = ctx.objs[is.fileIdx];
		uint8_t* dst = outBuf + os.fileOff + is.outOffset;
		std::memcpy(dst, obj.map.data + is.fileOffset, is.size);

		if (is.nRelocs == 0)
			return;
		const auto* rels = ctx.relocsOf(is);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			if (ri.isScattered()) {
				uint8_t rt = ri.sType();
				uint32_t rOff = ri.sAddress();
				if (rt == mo::kArmRelocHalfSectDiff && r + 1 < is.nRelocs) {
					const auto& pair = rels[++r];
					uint32_t otherHalf = pair.sAddress() & 0xFFFFu;
					uint32_t sA = kInvalidIdx, oA = 0, sB = kInvalidIdx, oB = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA) ||
					    !ctx.resolveInputAddr(obj, 0, pair.sValue(), sB, oB))
						continue;
					uint32_t addrA = ctx.sects[sA].outAddr + oA;
					uint32_t addrB = ctx.sects[sB].outAddr + oB;
					uint8_t len = ri.sLength();
					bool isMovt = (len & 1u) != 0, isThumb = (len & 2u) != 0;
					uint16_t curImm = isThumb
						? mo::decodeThumbMovImm(mo::readU16(dst + rOff), mo::readU16(dst + rOff + 2))
						: mo::decodeArmMovImm(mo::readU32(dst + rOff));
					uint32_t origExpr = isMovt ? ((static_cast<uint32_t>(curImm) << 16) | otherHalf) : ((otherHalf << 16) | curImm);
					int32_t addend = static_cast<int32_t>(origExpr - (ri.sValue() - pair.sValue()));
					uint32_t val = static_cast<uint32_t>(static_cast<int32_t>(addrA - addrB) + addend);
					uint16_t imm = isMovt ? static_cast<uint16_t>(val >> 16) : static_cast<uint16_t>(val & 0xFFFFu);
					if (isThumb) mo::encodeThumbMovImm(dst + rOff, imm);
					else mo::encodeArmMovImm(dst + rOff, imm);
				} else if ((rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) && r + 1 < is.nRelocs) {
					const auto& pair = rels[++r];
					uint32_t sA = kInvalidIdx, oA = 0, sB = kInvalidIdx, oB = 0;
					if (!ctx.resolveInputAddr(obj, 0, ri.sValue(), sA, oA) ||
					    !ctx.resolveInputAddr(obj, 0, pair.sValue(), sB, oB))
						continue;
					uint32_t cur = mo::readU32(dst + rOff);
					int32_t addend = static_cast<int32_t>(cur - (ri.sValue() - pair.sValue()));
					mo::writeU32(dst + rOff, static_cast<uint32_t>(static_cast<int32_t>((ctx.sects[sA].outAddr + oA) - (ctx.sects[sB].outAddr + oB)) + addend));
				}
			} else if (!ri.isExtern() && ri.type() == mo::kArmRelocVanilla) {
				uint32_t rOff = static_cast<uint32_t>(ri.rAddress);
				uint32_t cur = mo::readU32(dst + rOff);
				uint32_t tSect = kInvalidIdx, tOff = 0;
				if (ctx.resolveInputAddr(obj, ri.symNum(), cur, tSect, tOff))
					mo::writeU32(dst + rOff, ctx.sects[tSect].outAddr + tOff);
			} else if (!ri.isExtern() && (ri.type() == mo::kArmThumbRelocBR22 || ri.type() == mo::kArmThumb32BitBranch)) {
				uint32_t rOff = static_cast<uint32_t>(ri.rAddress);
				uint16_t hw1 = mo::readU16(dst + rOff);
				uint16_t hw2 = mo::readU16(dst + rOff + 2);
				uint32_t S = (hw1 >> 10) & 1u, J1 = (hw2 >> 13) & 1u, J2 = (hw2 >> 11) & 1u;
				uint32_t I1 = (~(J1 ^ S)) & 1u, I2 = (~(J2 ^ S)) & 1u;
				int32_t imm = static_cast<int32_t>((S << 24) | (I1 << 23) | (I2 << 22) | ((hw1 & 0x3FFu) << 12) | ((hw2 & 0x7FFu) << 1));
				if (S) imm |= ~0x01FFFFFF;
				uint32_t origTarget = (is.origAddr + rOff + 4u) + static_cast<uint32_t>(imm);
				uint32_t tSect = kInvalidIdx, tOff = 0;
				if (ctx.resolveInputAddr(obj, ri.symNum(), origTarget, tSect, tOff))
					mo::encodeThumbBranch22(dst + rOff, is.outAddr + rOff, ctx.sects[tSect].outAddr + tOff, true);
			} else if (!ri.isExtern() && ri.type() == mo::kArmRelocBR24) {
				uint32_t rOff = static_cast<uint32_t>(ri.rAddress);
				uint32_t insn = mo::readU32(dst + rOff);
				int32_t disp = static_cast<int32_t>((insn & 0x00FFFFFFu) << 2);
				if (disp & 0x02000000) disp |= ~0x03FFFFFF;
				bool isBLX = (insn & 0xFE000000u) == 0xFA000000u;
				if (isBLX) disp |= static_cast<int32_t>((insn >> 23) & 2u);
				uint32_t origTarget = (is.origAddr + rOff + 8u) + static_cast<uint32_t>(disp);
				uint32_t tSect = kInvalidIdx, tOff = 0;
				if (ctx.resolveInputAddr(obj, ri.symNum(), origTarget, tSect, tOff))
					mo::encodeArmBranch24(dst + rOff, is.outAddr + rOff, ctx.sects[tSect].outAddr + tOff, isBLX, (insn & 0x0F000000u) == 0x0B000000u);
			}
		}
	});
	for (size_t oi = 0; oi < ctx.outSects.size(); ++oi) {
		if (!outRelocs[oi].empty())
			std::memcpy(outBuf + sectRelOff[oi], outRelocs[oi].data(), outRelocs[oi].size() * sizeof(mo::RelocInfo));
	}
	if (!symTab.empty()) std::memcpy(outBuf + symOff, symTab.data(), symTab.size() * sizeof(mo::NList32));
	if (!strPool.empty()) std::memcpy(outBuf + strOff, strPool.data(), strPool.size());

	::munmap(outBuf, fileSize);
	::close(fd);
	::chmod(tmpl.data(), 0644);
	if (::rename(tmpl.data(), ctx.outputPath.c_str()) != 0) {
		::unlink(tmpl.data());
		return ctx.fail("rename -r output failed");
	}
	if (ctx.printStats) {
		std::fprintf(stderr, "  [fast -r] write=%.2fms (sects=%zu out=%u B)\n",
		             (mediocre::nowNs() - tStart) / 1e6, ctx.outSects.size(), fileSize);
	}
	return true;
}

bool writeOutput(Context& ctx) {
	if (ctx.isReloc)
		return writeRelocatable(ctx);
	return writeMergedBinary(ctx);
}

bool tryLink(Options& opts, int argc, const char* const argv[], bool printStats) {
	(void)argc; (void)argv;
	Context ctx;
	ctx.opts = &opts;
	ctx.printStats = printStats;

	const bool logFallback = printStats || mediocre::config().forceFast;
	uint64_t t0 = printStats ? mediocre::nowNs() : 0;
	if (!checkEligibility(opts, ctx)) {
		if (logFallback && !mediocre::config().forceClassic)
			std::fprintf(stderr, "ld_mediocre: fast fallback: %s\n", ctx.fallbackReason.c_str());
		return false;
	}

	if (!parseAllInputs(ctx)) {
		if (logFallback)
			std::fprintf(stderr, "  [fast] fallback: %s\n", ctx.fallbackReason.c_str());
		return false;
	}
	uint64_t t1 = printStats ? mediocre::nowNs() : 0;

	// If any input contains bitcode, compile via libLTO straight into the section-based engine.
	bool hasBC = false;
	for (const auto& o : ctx.objs) {
		if (o.isBitcode) { hasBC = true; break; }
	}
	if (hasBC && !runFastLTO(ctx)) {
		if (logFallback)
			std::fprintf(stderr, "  [fast] fallback: %s\n", ctx.fallbackReason.c_str());
		return false;
	}

	bool ok = resolveSymbols(ctx) && runDeadStrip(ctx) && writeOutput(ctx);
	uint64_t t2 = printStats ? mediocre::nowNs() : 0;

	if (printStats) {
		if (ok) {
			std::fprintf(stderr, "ld_mediocre [fast] total=%.2fms (parse=%.2fms resolve+write=%.2fms) RSS=%.2f MiB\n",
			             (t2 - t0) / 1e6, (t1 - t0) / 1e6, (t2 - t1) / 1e6,
			             mediocre::getPeakRSSBytes() / (1024.0 * 1024.0));
		} else {
			std::fprintf(stderr, "  [fast] fallback: %s\n", ctx.fallbackReason.c_str());
		}
	} else if (!ok && logFallback) {
		std::fprintf(stderr, "  [fast] fallback: %s\n", ctx.fallbackReason.c_str());
	}
	return ok;
}

} // namespace fast
