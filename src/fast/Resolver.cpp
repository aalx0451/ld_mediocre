#include "FastLink.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "Options.h"

namespace fast {

static inline uint32_t shardFor(std::string_view name) noexcept {
	return static_cast<uint32_t>(mediocre::hashBytes(name.data(), name.size())) & (kNumShards - 1u);
}

uint32_t Context::internGlobalSym(std::string_view name) {
	const uint32_t shIdx = shardFor(name);
	SymShard& sh = shards[shIdx];
	std::lock_guard<std::mutex> lock(sh.mu);
	auto [it, inserted] = sh.map.try_emplace(name, kInvalidIdx);
	if (!inserted)
		return it->second;
	uint32_t idx;
	if (preallocSyms > 0) {
		idx = nextSymIdx.fetch_add(1, std::memory_order_relaxed);
		gsyms[idx].name = name;
	} else {
		std::lock_guard<std::mutex> glock(symsMu);
		idx = static_cast<uint32_t>(gsyms.size());
		GlobalSym gs;
		gs.name = name;
		gsyms.push_back(gs);
	}
	it->second = idx;
	return idx;
}

uint32_t Context::findGlobalSym(std::string_view name) const noexcept {
	const SymShard& sh = shards[shardFor(name)];
	auto it = sh.map.find(name);
	return (it != sh.map.end()) ? it->second : kInvalidIdx;
}

uint32_t Context::mapSymSect(const ObjFile& obj, uint32_t sectNum1, uint32_t origVal, uint32_t& outOff) const noexcept {
	if (sectNum1 < 1 || sectNum1 > obj.sectCount)
		return kInvalidIdx;
	const uint32_t s0 = sectNum1 - 1;
	if (!obj.origSectMap.empty() && s0 < obj.origSectMap.size() && obj.origSectMap[s0].second > 0) {
		const uint32_t base = obj.origSectMap[s0].first;
		const uint32_t cnt = obj.origSectMap[s0].second;
		// Binary search last subsection with origAddr <= origVal
		uint32_t lo = 0, hi = cnt;
		while (lo + 1 < hi) {
			uint32_t mid = lo + (hi - lo) / 2;
			if (sects[base + mid].origAddr <= origVal)
				lo = mid;
			else
				hi = mid;
		}
		const InputSection& is = sects[base + lo];
		outOff = origVal - is.origAddr;
		return base + lo;
	}
	const uint32_t gi = obj.globalSectBase + s0;
	outOff = origVal - sects[gi].origAddr;
	return gi;
}

bool Context::resolveInputAddr(const ObjFile& obj, uint32_t sectNum1, uint32_t addr,
                               uint32_t& outSectIdx, uint32_t& outOff) const noexcept {
	auto checkRange = [&](uint32_t s0) -> bool {
		if (!obj.origSectMap.empty() && s0 < obj.origSectMap.size() && obj.origSectMap[s0].second > 0) {
			const uint32_t base = obj.origSectMap[s0].first;
			const uint32_t cnt = obj.origSectMap[s0].second;
			const uint32_t firstAddr = sects[base].origAddr;
			const InputSection& last = sects[base + cnt - 1];
			if (addr < firstAddr || addr > last.origAddr + last.size)
				return false;
			uint32_t lo = 0, hi = cnt;
			while (lo + 1 < hi) {
				uint32_t mid = lo + (hi - lo) / 2;
				if (sects[base + mid].origAddr <= addr)
					lo = mid;
				else
					hi = mid;
			}
			outSectIdx = base + lo;
			outOff = addr - sects[base + lo].origAddr;
			return true;
		}
		uint32_t gi = obj.globalSectBase + s0;
		const InputSection& is = sects[gi];
		if (addr >= is.origAddr && addr <= is.origAddr + is.size) {
			outSectIdx = gi;
			outOff = addr - is.origAddr;
			return true;
		}
		return false;
	};

	if (sectNum1 >= 1 && sectNum1 <= obj.sectCount && checkRange(sectNum1 - 1))
		return true;
	for (uint32_t si = 0; si < obj.sectCount; ++si) {
		const InputSection& orig = sects[obj.globalSectBase + si];
		if (orig.isDebug || orig.isCompactUnwind)
			continue;
		if (!obj.origSectMap.empty() && si < obj.origSectMap.size() && obj.origSectMap[si].second > 0) {
			const uint32_t base = obj.origSectMap[si].first;
			const uint32_t cnt = obj.origSectMap[si].second;
			const InputSection& first = sects[base];
			const InputSection& last = sects[base + cnt - 1];
			if (addr >= first.origAddr && addr < last.origAddr + last.size && checkRange(si))
				return true;
		} else if (addr >= orig.origAddr && addr < orig.origAddr + orig.size) {
			outSectIdx = obj.globalSectBase + si;
			outOff = addr - orig.origAddr;
			return true;
		}
	}
	for (uint32_t si = 0; si < obj.sectCount; ++si) {
		if (checkRange(si))
			return true;
	}
	return false;
}

static void mergeObjDef(Context& ctx, uint32_t objIdx, ObjSym& os, GlobalSym& gs) {
	const uint8_t nt = os.nType & mo::kNType;
	const ObjFile& obj = ctx.objs[objIdx];

	if (nt == mo::kNUndf) {
		if (os.value != 0) {
			// Tentative/common symbol
			if (gs.kind == SymUndef || gs.kind == SymDylib) {
				gs.kind = SymTentative;
				gs.fileIdx = objIdx;
				gs.sectIdx = kInvalidIdx;
				gs.value = os.value;
				gs.isFromObj = true;
			} else if (gs.kind == SymTentative && os.value > gs.value) {
				gs.fileIdx = objIdx;
				gs.value = os.value;
			}
		} else {
			if (os.isWeakRef && gs.kind == SymUndef)
				gs.isWeakImport = true;
		}
		return;
	}

	if (nt == mo::kNAbs) {
		if (gs.kind == SymUndef || gs.kind == SymDylib || (gs.kind == SymDefined && gs.isWeakDef && !os.isWeakDef)) {
			gs.kind = SymAbsolute;
			gs.fileIdx = objIdx;
			gs.sectIdx = kInvalidIdx;
			gs.value = os.value;
			gs.isWeakDef = os.isWeakDef;
			gs.isPrivateExtern = os.isPrivateExtern;
			gs.isFromObj = true;
		}
		return;
	}

	if (nt == mo::kNSect && os.sectNum1 >= 1 && os.sectNum1 <= obj.sectCount) {
		uint32_t gi = obj.globalSectBase + (os.sectNum1 - 1);
		const InputSection& is = ctx.sects[gi];
		uint32_t off = os.value - is.origAddr;

		bool replace = false;
		if (gs.kind == SymUndef || gs.kind == SymTentative) {
			replace = true;
		} else if (gs.kind == SymDylib) {
			if (gs.isWeakDef)
				gs.overridesDylibWeak = true;
			replace = true;
		} else if (gs.kind == SymDefined) {
			if (gs.isWeakDef && !os.isWeakDef)
				replace = true;
			else if (gs.isWeakDef && os.isWeakDef && !os.isPrivateExtern && gs.isPrivateExtern)
				replace = true;
		}
		if (replace) {
			gs.kind = SymDefined;
			gs.fileIdx = objIdx;
			gs.sectIdx = gi;
			gs.value = off;
			gs.isWeakDef = os.isWeakDef;
			gs.isPrivateExtern = os.isPrivateExtern;
			gs.isThumb = os.isThumb;
			gs.isFromObj = true;
			gs.isWeakImport = false;
		}
	}
}

static bool extractArchiveMember(const ArchiveFile& ar, uint32_t memberOff,
                                 const uint8_t*& outData, size_t& outSize, std::string& outName) {
	if (memberOff + 60 > ar.map.size)
		return false;
	const char* hdr = reinterpret_cast<const char*>(ar.map.data + memberOff);
	char nameBuf[17]{};
	std::memcpy(nameBuf, hdr, 16);
	char sizeBuf[11]{};
	std::memcpy(sizeBuf, hdr + 48, 10);
	size_t mSize = static_cast<size_t>(std::strtoull(sizeBuf, nullptr, 10));
	size_t bodyOff = memberOff + 60;
	outName = nameBuf;
	while (!outName.empty() && outName.back() == ' ')
		outName.pop_back();
	if (std::strncmp(nameBuf, "#1/", 3) == 0) {
		size_t extLen = static_cast<size_t>(std::strtoull(nameBuf + 3, nullptr, 10));
		if (bodyOff + extLen > ar.map.size || extLen > mSize)
			return false;
		outName.assign(reinterpret_cast<const char*>(ar.map.data + bodyOff),
		               strnlen(reinterpret_cast<const char*>(ar.map.data + bodyOff), extLen));
		bodyOff += extLen;
		mSize -= extLen;
	}
	if (bodyOff + mSize > ar.map.size)
		return false;
	outData = ar.map.data + bodyOff;
	outSize = mSize;
	return true;
}

bool resolveSymbols(Context& ctx) {
	// Pre-allocate exact upper bound on unique external symbols -> zero global mutex during parallel interning.
	size_t maxExtSyms = 0;
	for (const auto& o : ctx.objs) {
		if (!o.isBitcode)
			maxExtSyms += o.syms.size();
	}
	ctx.gsyms.resize(maxExtSyms + 16);
	ctx.preallocSyms = static_cast<uint32_t>(maxExtSyms + 16);
	ctx.nextSymIdx.store(0, std::memory_order_relaxed);

	const size_t initialObjCount = ctx.objs.size();
	mediocre::parallelFor(initialObjCount, [&](size_t oi) {
		ObjFile& obj = ctx.objs[oi];
		if (obj.isBitcode)
			return;
		for (auto& os : obj.syms) {
			if (!os.isExtern || os.name.empty())
				continue;
			os.globalSymIdx = ctx.internGlobalSym(os.name);
		}
	});
	ctx.preallocSyms = 0;
	ctx.gsyms.resize(ctx.nextSymIdx.load(std::memory_order_relaxed));

	// Deterministic winner selection in ordinal order (exact weak/strong semantics).
	for (uint32_t oi = 0; oi < initialObjCount; ++oi) {
		ObjFile& obj = ctx.objs[oi];
		if (obj.isBitcode)
			continue;
		for (auto& os : obj.syms) {
			if (!os.isExtern || os.globalSymIdx == kInvalidIdx)
				continue;
			mergeObjDef(ctx, oi, os, ctx.gsyms[os.globalSymIdx]);
		}
	}

	// Build archive symbol lookup table for fast demand pulling.
	mediocre::FlatMap<std::string_view, std::pair<uint32_t, uint32_t>,
	                  mediocre::StringViewHash, mediocre::StringViewEq> arSymMap;
	if (!ctx.archives.empty()) {
		size_t totalArSyms = 0;
		for (const auto& ar : ctx.archives)
			totalArSyms += ar.symdef.size();
		arSymMap.reserve(totalArSyms + 16);
		for (uint32_t ai = 0; ai < ctx.archives.size(); ++ai) {
			const auto& ar = ctx.archives[ai];
			if (ar.map.size < 68)
				continue;
			const char* hdr = reinterpret_cast<const char*>(ar.map.data + 8);
			char nameBuf[17]{};
			std::memcpy(nameBuf, hdr, 16);
			size_t bodyOff = 68;
			if (std::strncmp(nameBuf, "#1/", 3) == 0)
				bodyOff += static_cast<size_t>(std::strtoull(nameBuf + 3, nullptr, 10));
			if (bodyOff + 4 > ar.map.size)
				continue;
			uint32_t ranSize = mo::readU32(ar.map.data + bodyOff);
			const char* strBase = reinterpret_cast<const char*>(ar.map.data + bodyOff + 4 + ranSize + 4);
			for (const auto& ref : ar.symdef) {
				std::string_view nm(strBase + ref.nameStrOff);
				arSymMap.try_emplace(nm, std::make_pair(ai, ref.memberOff));
			}
		}
	}

	// Pull needed archive members until fixed point.
	if (!arSymMap.empty()) {
		bool progress = true;
		while (progress) {
			progress = false;
			const size_t nSyms = ctx.gsyms.size();
			for (size_t gi = 0; gi < nSyms; ++gi) {
				if (ctx.gsyms[gi].kind != SymUndef)
					continue;
				auto it = arSymMap.find(ctx.gsyms[gi].name);
				if (it == arSymMap.end())
					continue;
				uint32_t ai = it->second.first;
				uint32_t mOff = it->second.second;
				ArchiveFile& ar = ctx.archives[ai];
				if (std::find(ar.pulledMemberOffsets.begin(), ar.pulledMemberOffsets.end(), mOff) != ar.pulledMemberOffsets.end())
					continue;
				ar.pulledMemberOffsets.push_back(mOff);
				const uint8_t* mData = nullptr;
				size_t mSize = 0;
				std::string mName;
				if (!extractArchiveMember(ar, mOff, mData, mSize, mName))
					return ctx.fail("invalid archive member");
				uint32_t newObjIdx = kInvalidIdx;
				if (!parseObjectBuffer(ctx, mData, mSize, ar.path + "(" + mName + ")",
				                       static_cast<uint32_t>(ctx.objs.size()), true, newObjIdx))
					return false;
				ObjFile& nobj = ctx.objs[newObjIdx];
				if (nobj.hasCompactUnwind)
					ctx.hasCompactUnwind = true;
				for (auto& os : nobj.syms) {
					if (!os.isExtern || os.name.empty())
						continue;
					os.globalSymIdx = ctx.internGlobalSym(os.name);
					mergeObjDef(ctx, newObjIdx, os, ctx.gsyms[os.globalSymIdx]);
				}
				progress = true;
			}
		}
	}

	// Match remaining undefined symbols against linked dylib export tries (O(len) point lookup).
	if (!ctx.dylibs.empty()) {
		if (ctx.isExe || ctx.isDylib)
			ctx.internGlobalSym("dyld_stub_binder");

		for (size_t gi = 0; gi < ctx.gsyms.size(); ++gi) {
			GlobalSym& gs = ctx.gsyms[gi];
			if (gs.kind != SymUndef)
				continue;
			for (uint32_t di = 0; di < ctx.dylibs.size(); ++di) {
				const DylibFile& dl = ctx.dylibs[di];
				uint32_t flags = 0;
				if (lookupDylibExport(dl, gs.name, flags)) {
					gs.kind = SymDylib;
					gs.fileIdx = (dl.umbrellaDylibIdx != kInvalidIdx) ? dl.umbrellaDylibIdx : di;
					gs.isWeakDef = (flags & mo::kExportFlagsWeakDef) != 0;
					gs.isWeakImport = gs.isWeakImport || ctx.dylibs[gs.fileIdx].forcedWeak;
					ctx.dylibs[gs.fileIdx].isReferenced = true;
					break;
				}
			}
		}
	}

	if (!ctx.isReloc) {
		// Verify no unresolved non-weak symbols remain.
		for (const auto& gs : ctx.gsyms) {
			if (gs.kind == SymUndef && !gs.isWeakImport) {
				// Let ld64 format the exact undefined-symbol diagnostic and search re-exported dylibs.
				return ctx.fail("undefined symbol or reexport needed");
			}
		}
		if (ctx.isExe) {
			ctx.entrySymIdx = ctx.findGlobalSym(ctx.entryName);
			if (ctx.entrySymIdx == kInvalidIdx || ctx.gsyms[ctx.entrySymIdx].kind != SymDefined)
				return ctx.fail("entry point not found");
		}
		ctx.dyldStubBinderIdx = ctx.findGlobalSym("dyld_stub_binder");
	}

	// Resolve N_INDR alias symbols (follow up to a bounded chain depth).
	bool hasIndr = false;
	for (uint32_t oi = 0; oi < ctx.objs.size(); ++oi) {
		const ObjFile& obj = ctx.objs[oi];
		if (obj.isBitcode) continue;
		for (const auto& os : obj.syms) {
			if (os.isExtern && (os.nType & mo::kNType) == mo::kNIndr && !os.indrTarget.empty()) {
				hasIndr = true;
				break;
			}
		}
		if (hasIndr) break;
	}
	if (hasIndr) {
		for (uint32_t oi = 0; oi < ctx.objs.size(); ++oi) {
			const ObjFile& obj = ctx.objs[oi];
			if (obj.isBitcode) continue;
			for (const auto& os : obj.syms) {
				if (!os.isExtern || (os.nType & mo::kNType) != mo::kNIndr || os.globalSymIdx == kInvalidIdx)
					continue;
				uint32_t targetIdx = ctx.internGlobalSym(os.indrTarget);
				if (targetIdx != kInvalidIdx && targetIdx != os.globalSymIdx) {
					GlobalSym& dst = ctx.gsyms[os.globalSymIdx];
					const GlobalSym& src = ctx.gsyms[targetIdx];
					if (dst.kind == SymUndef && src.kind != SymUndef) {
						std::string_view keepName = dst.name;
						dst = src;
						dst.name = keepName;
					}
				}
			}
		}
	}

	// Apply -exported_symbols_list / -unexported_symbols_list filters if specified.
	if (!ctx.isReloc && ctx.opts->hasExportRestrictList()) {
		for (auto& gs : ctx.gsyms) {
			if (gs.kind != SymDefined || gs.name.empty())
				continue;
			if (!ctx.opts->shouldExport(gs.name.data()))
				gs.isPrivateExtern = true;
		}
	}

	// Assign compact 1-based ordinals to referenced dylibs.
	for (uint32_t di = 0; di < ctx.dylibs.size(); ++di) {
		if (ctx.dylibs[di].isReferenced || ctx.dylibs[di].forcedWeak) {
			ctx.usedDylibs.push_back(di);
			ctx.dylibs[di].dylibOrdinal = static_cast<uint32_t>(ctx.usedDylibs.size());
		}
	}

	return true;
}

static void splitSubsectionsForDeadStrip(Context& ctx) {
	const uint32_t origObjCount = static_cast<uint32_t>(ctx.objs.size());

	// Per-object split plan computed completely in parallel with zero vector<vector<RelocInfo>> allocations.
	struct SectSplit {
		uint32_t s0 = 0;
		uint32_t firstSub = 0;
		uint32_t subCount = 0;
		uint32_t relBase = 0;
		uint32_t relCount = 0;
		std::vector<uint32_t> breaks;
	};
	struct ObjSplitPlan {
		std::vector<SectSplit> splits;
		std::vector<InputSection> newSects;
		std::vector<mo::RelocInfo> newRels;
	};
	std::vector<ObjSplitPlan> plans(origObjCount);

	mediocre::parallelFor(origObjCount, [&](size_t oi) {
		ObjFile& obj = ctx.objs[oi];
		if (obj.isBitcode || (obj.headerFlags & mo::kMHSubsectionsViaSymbols) == 0 || obj.sectCount == 0)
			return;

		// Single flat bucketed gather of candidate break offsets (no per-section alloc when unsplit).
		std::vector<std::vector<uint32_t>> breaks(obj.sectCount);
		for (const auto& os : obj.syms) {
			if ((os.nType & mo::kNStab) != 0 || os.isAltEntry)
				continue;
			if ((os.nType & mo::kNType) != mo::kNSect || os.sectNum1 < 1 || os.sectNum1 > obj.sectCount)
				continue;
			const uint32_t s0 = os.sectNum1 - 1;
			const InputSection& is = ctx.sects[obj.globalSectBase + s0];
			if (is.isDebug || is.isCompactUnwind || is.isCString || is.isLiteral || is.size == 0)
				continue;
			if (os.value < is.origAddr || os.value >= is.origAddr + is.size)
				continue;
			breaks[s0].push_back(os.value - is.origAddr);
		}

		ObjSplitPlan& plan = plans[oi];
		size_t totalNewSects = 0;
		size_t totalNewRels = 0;
		for (uint32_t s0 = 0; s0 < obj.sectCount; ++s0) {
			auto& b = breaks[s0];
			if (b.empty())
				continue;
			b.push_back(0);
			std::sort(b.begin(), b.end());
			b.erase(std::unique(b.begin(), b.end()), b.end());
			if (b.size() < 2)
				continue;
			const InputSection& orig = ctx.sects[obj.globalSectBase + s0];
			SectSplit sp;
			sp.s0 = s0;
			sp.firstSub = static_cast<uint32_t>(totalNewSects);
			sp.subCount = static_cast<uint32_t>(b.size());
			sp.relBase = static_cast<uint32_t>(totalNewRels);
			sp.relCount = orig.nRelocs;
			sp.breaks = std::move(b);
			totalNewSects += sp.subCount;
			totalNewRels += orig.nRelocs;
			plan.splits.push_back(std::move(sp));
		}
		if (plan.splits.empty())
			return;

		plan.newSects.reserve(totalNewSects);
		plan.newRels.resize(totalNewRels);

		// Reusable scratch vectors across all split sections in this object.
		std::vector<uint32_t> counts;
		std::vector<uint32_t> cursor;
		std::vector<uint32_t> relChunk;

		for (auto& sp : plan.splits) {
			const uint32_t origIdx = obj.globalSectBase + sp.s0;
			const InputSection orig = ctx.sects[origIdx];
			const auto& b = sp.breaks;
			const uint32_t subCount = sp.subCount;

			counts.assign(subCount, 0);
			cursor.assign(subCount, 0);
			uint32_t actualRelCount = 0;

			if (orig.nRelocs > 0) {
				const auto* rels = reinterpret_cast<const mo::RelocInfo*>(obj.map.data + orig.relocOffset);
				relChunk.resize(orig.nRelocs);
				// Pass 1: assign each reloc (and paired scattered reloc) to its subsection and count.
				// Fast hint: LLVM emits relocs sorted descending (or ascending), so check last chunk first.
				uint32_t lastCi = 0;
				for (uint32_t r = 0; r < orig.nRelocs; ++r) {
					const mo::RelocInfo ri = rels[r];
					const uint32_t rAddr = ri.isScattered() ? ri.sAddress() : static_cast<uint32_t>(ri.rAddress);
					uint32_t ci = lastCi;
					if (!(b[ci] <= rAddr && (ci + 1 == subCount || rAddr < b[ci + 1]))) {
						auto it = std::upper_bound(b.begin(), b.end(), rAddr);
						ci = (it == b.begin()) ? 0 : static_cast<uint32_t>((it - b.begin()) - 1);
						if (ci >= subCount) ci = subCount - 1;
						lastCi = ci;
					}
					relChunk[r] = ci;
					counts[ci]++;
					if (ri.isScattered()) {
						const uint8_t rt = ri.sType();
						if ((rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) &&
						    r + 1 < orig.nRelocs) {
							relChunk[r + 1] = ci;
							counts[ci]++;
							++r;
						}
					}
				}
				// Prefix sum offsets inside plan.newRels[sp.relBase..]
				uint32_t acc = sp.relBase;
				for (uint32_t ci = 0; ci < subCount; ++ci) {
					cursor[ci] = acc;
					acc += counts[ci];
				}
				actualRelCount = acc - sp.relBase;
				// Pass 2: scatter into contiguous flat buffer.
				for (uint32_t r = 0; r < orig.nRelocs; ++r) {
					const uint32_t ci = relChunk[r];
					mo::RelocInfo adj = rels[r];
					if (adj.isScattered()) {
						uint32_t newAddr = adj.sAddress() - b[ci];
						adj.rAddress = static_cast<int32_t>((static_cast<uint32_t>(adj.rAddress) & 0xFF000000u) | (newAddr & 0x00FFFFFFu));
					} else {
						adj.rAddress = static_cast<int32_t>(static_cast<uint32_t>(adj.rAddress) - b[ci]);
					}
					plan.newRels[cursor[ci]++] = adj;
					if (rels[r].isScattered()) {
						const uint8_t rt = rels[r].sType();
						if ((rt == mo::kArmRelocHalfSectDiff || rt == mo::kArmRelocSectDiff || rt == mo::kArmRelocLocalSectDiff) &&
						    r + 1 < orig.nRelocs) {
							plan.newRels[cursor[ci]++] = rels[++r];
						}
					}
				}
			}
			(void)actualRelCount;

			uint32_t runningRelOff = sp.relBase;
			for (uint32_t ci = 0; ci < subCount; ++ci) {
				InputSection sub = orig;
				const uint32_t off = b[ci];
				const uint32_t nextOff = (ci + 1 < subCount) ? b[ci + 1] : orig.size;
				sub.origAddr = orig.origAddr + off;
				sub.fileOffset = orig.isZeroFill ? 0 : (orig.fileOffset + off);
				sub.size = nextOff - off;
				sub.alignExp = static_cast<uint16_t>((off == 0) ? orig.alignExp : std::min<uint16_t>(orig.alignExp, 1u));
				sub.nRelocs = counts[ci];
				sub.subRelocBase = (counts[ci] > 0) ? runningRelOff : kInvalidIdx;
				runningRelOff += counts[ci];
				sub.live = 0;
				plan.newSects.push_back(sub);
			}
		}
	});

	// Exact single-shot reserve + prefix sum assembly.
	size_t addSects = 0, addRels = 0;
	for (const auto& p : plans) {
		addSects += p.newSects.size();
		addRels += p.newRels.size();
	}
	const uint32_t baseSectAll = static_cast<uint32_t>(ctx.sects.size());
	const uint32_t baseRelAll = static_cast<uint32_t>(ctx.subRelocs.size());
	ctx.sects.reserve(baseSectAll + addSects);
	ctx.subRelocs.reserve(baseRelAll + addRels);

	uint32_t sectCur = baseSectAll;
	uint32_t relCur = baseRelAll;
	for (uint32_t oi = 0; oi < origObjCount; ++oi) {
		auto& p = plans[oi];
		if (p.splits.empty())
			continue;
		ObjFile& obj = ctx.objs[oi];
		obj.origSectMap.assign(obj.sectCount, {0u, 0u});
		for (const auto& sp : p.splits) {
			const uint32_t origIdx = obj.globalSectBase + sp.s0;
			ctx.sects[origIdx].isDebug = 1;
			ctx.sects[origIdx].live = 0;
			obj.origSectMap[sp.s0] = {sectCur + sp.firstSub, sp.subCount};
		}
		for (auto& sub : p.newSects) {
			if (sub.subRelocBase != kInvalidIdx)
				sub.subRelocBase += relCur;
			ctx.sects.push_back(sub);
		}
		ctx.subRelocs.insert(ctx.subRelocs.end(), p.newRels.begin(), p.newRels.end());
		sectCur += static_cast<uint32_t>(p.newSects.size());
		relCur += static_cast<uint32_t>(p.newRels.size());
	}

	// Remap all defined GlobalSyms into their exact subsection (parallelized across symbols).
	mediocre::parallelFor(ctx.gsyms.size(), [&](size_t gi) {
		GlobalSym& gs = ctx.gsyms[gi];
		if (gs.kind != SymDefined || gs.fileIdx >= origObjCount)
			return;
		const ObjFile& obj = ctx.objs[gs.fileIdx];
		if (obj.origSectMap.empty())
			return;
		const InputSection& origSect = ctx.sects[gs.sectIdx];
		const uint32_t origVal = origSect.origAddr + gs.value;
		uint32_t newOff = 0;
		uint32_t newSect = ctx.mapSymSect(obj, origSect.sectNum1, origVal, newOff);
		if (newSect != kInvalidIdx) {
			gs.sectIdx = newSect;
			gs.value = newOff;
		}
	});
}

bool runDeadStrip(Context& ctx) {
	if (!ctx.deadStrip || ctx.isReloc)
		return true;

	const uint64_t t0 = ctx.printStats ? mediocre::nowNs() : 0;
	splitSubsectionsForDeadStrip(ctx);
	const uint64_t t1 = ctx.printStats ? mediocre::nowNs() : 0;

	// Mark all non-debug sections dead initially, then BFS from roots directly over raw relocs.
	for (auto& is : ctx.sects)
		is.live = 0;

	std::vector<uint32_t> work;
	work.reserve(ctx.sects.size() / 2 + 64);
	size_t head = 0;
	auto markSect = [&](uint32_t si) {
		if (si == kInvalidIdx || si >= ctx.sects.size())
			return;
		InputSection& is = ctx.sects[si];
		if (is.isDebug || is.isCompactUnwind || is.live)
			return;
		is.live = 1;
		work.push_back(si);
	};

	if (ctx.isExe && ctx.entrySymIdx != kInvalidIdx)
		markSect(ctx.gsyms[ctx.entrySymIdx].sectIdx);

	if (ctx.isDylib) {
		for (const auto& gs : ctx.gsyms) {
			if (gs.kind == SymDefined && !gs.isPrivateExtern)
				markSect(gs.sectIdx);
		}
	}

	for (uint32_t si = 0; si < ctx.sects.size(); ++si) {
		const InputSection& is = ctx.sects[si];
		if (is.isDebug || is.isCompactUnwind)
			continue;
		const uint32_t stype = is.flags & mo::kSectionTypeMask;
		if ((is.flags & mo::kSAttrNoDeadStrip) != 0 ||
		    stype == mo::kSModInitFuncPointers ||
		    stype == mo::kSModTermFuncPointers ||
		    std::strncmp(is.sectName, "__objc_", 7) == 0) {
			markSect(si);
		}
	}

	for (const auto& obj : ctx.objs) {
		if (obj.isBitcode)
			continue;
		for (const auto& os : obj.syms) {
			if (!os.isNoDeadStrip)
				continue;
			if (os.isExtern && os.globalSymIdx != kInvalidIdx) {
				const GlobalSym& gs = ctx.gsyms[os.globalSymIdx];
				if (gs.kind == SymDefined)
					markSect(gs.sectIdx);
			} else if ((os.nType & mo::kNStab) == 0 && (os.nType & mo::kNType) == mo::kNSect &&
			           os.sectNum1 >= 1 && os.sectNum1 <= obj.sectCount) {
				uint32_t off = 0;
				markSect(ctx.mapSymSect(obj, os.sectNum1, os.value, off));
			}
		}
	}

	while (head < work.size()) {
		uint32_t si = work[head++];
		const InputSection& is = ctx.sects[si];
		if (is.nRelocs == 0)
			continue;
		const ObjFile& obj = ctx.objs[is.fileIdx];
		const auto* rels = ctx.relocsOf(is);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			if (ri.isScattered()) {
				uint8_t rt = ri.sType();
				if (rt == mo::kArmRelocPair)
					continue;
				uint32_t targetSect = kInvalidIdx, targetOff = 0;
				if (ctx.resolveInputAddr(obj, 0, ri.sValue(), targetSect, targetOff))
					markSect(targetSect);
			} else {
				uint8_t rt = ri.type();
				if (rt == mo::kArmRelocPair)
					continue;
				if (ri.isExtern()) {
					uint32_t sn = ri.symNum();
					if (sn < obj.syms.size()) {
						uint32_t gi = obj.syms[sn].globalSymIdx;
						if (gi != kInvalidIdx) {
							ctx.gsyms[gi].live = true;
							if (ctx.gsyms[gi].kind == SymDefined)
								markSect(ctx.gsyms[gi].sectIdx);
						}
					}
				} else {
					uint32_t sectNum1 = ri.symNum();
					if (sectNum1 >= 1 && sectNum1 <= obj.sectCount) {
						uint32_t targetSect = kInvalidIdx, targetOff = 0;
						const InputSection& orig = ctx.sects[obj.globalSectBase + (sectNum1 - 1)];
						if (!obj.origSectMap.empty() && obj.origSectMap[sectNum1 - 1].second > 0) {
							if (rt == mo::kArmRelocVanilla) {
								const uint8_t* loc = obj.map.data + is.fileOffset + static_cast<uint32_t>(ri.rAddress);
								uint32_t val = mo::readU32(loc);
								if (ctx.resolveInputAddr(obj, sectNum1, val, targetSect, targetOff))
									markSect(targetSect);
							} else if (rt == mo::kArmThumbRelocBR22 || rt == mo::kArmThumb32BitBranch) {
								const uint8_t* loc = obj.map.data + is.fileOffset + static_cast<uint32_t>(ri.rAddress);
								uint16_t hw1 = mo::readU16(loc);
								uint16_t hw2 = mo::readU16(loc + 2);
								uint32_t S = (hw1 >> 10) & 1u, J1 = (hw2 >> 13) & 1u, J2 = (hw2 >> 11) & 1u;
								uint32_t I1 = (~(J1 ^ S)) & 1u, I2 = (~(J2 ^ S)) & 1u;
								int32_t imm = static_cast<int32_t>((S << 24) | (I1 << 23) | (I2 << 22) | ((hw1 & 0x3FFu) << 12) | ((hw2 & 0x7FFu) << 1));
								if (S) imm |= ~0x01FFFFFF;
								uint32_t targetAddr = (is.origAddr + static_cast<uint32_t>(ri.rAddress) + 4u) + static_cast<uint32_t>(imm);
								if (ctx.resolveInputAddr(obj, sectNum1, targetAddr, targetSect, targetOff))
									markSect(targetSect);
							} else {
								markSect(obj.origSectMap[sectNum1 - 1].first);
							}
						} else if (!orig.isDebug) {
							markSect(obj.globalSectBase + (sectNum1 - 1));
						}
					}
				}
			}
		}
	}

	for (auto& gs : ctx.gsyms) {
		if (gs.kind == SymDefined && gs.sectIdx != kInvalidIdx)
			gs.live = ctx.sects[gs.sectIdx].live;
	}
	if (ctx.printStats) {
		std::fprintf(stderr, "  [fast] dead_strip split=%.2fms gc=%.2fms (sects=%zu live=%zu subrel=%zu)\n",
		             (t1 - t0) / 1e6, (mediocre::nowNs() - t1) / 1e6,
		             ctx.sects.size(), work.size(), ctx.subRelocs.size());
	}
	return true;
}

} // namespace fast
