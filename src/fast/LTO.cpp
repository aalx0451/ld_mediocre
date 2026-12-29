#include "FastLink.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include "Options.h"

#ifdef LTO_SUPPORT
#include "llvm-c/lto.h"
#endif

namespace fast {

#ifdef LTO_SUPPORT
struct LTOApi {
	void* handle = nullptr;
	lto_module_t (*mod_create)(const void*, size_t, const char*) = nullptr;
	void (*mod_dispose)(lto_module_t) = nullptr;
	unsigned int (*mod_get_num_syms)(lto_module_t) = nullptr;
	const char* (*mod_get_sym_name)(lto_module_t, unsigned int) = nullptr;
	lto_symbol_attributes (*mod_get_sym_attr)(lto_module_t, unsigned int) = nullptr;
	lto_code_gen_t (*cg_create)(void) = nullptr;
	void (*cg_dispose)(lto_code_gen_t) = nullptr;
	lto_bool_t (*cg_add_mod)(lto_code_gen_t, lto_module_t) = nullptr;
	void (*cg_set_pic)(lto_code_gen_t, lto_codegen_model) = nullptr;
	void (*cg_preserve)(lto_code_gen_t, const char*) = nullptr;
	void (*cg_debug_opts)(lto_code_gen_t, const char*) = nullptr;
	lto_bool_t (*cg_optimize)(lto_code_gen_t) = nullptr;
	const void* (*cg_compile_opt)(lto_code_gen_t, size_t*) = nullptr;
	unsigned (*cg_compile_opt_split)(lto_code_gen_t, unsigned, const char**) = nullptr;
	const void* (*cg_compile)(lto_code_gen_t, size_t*) = nullptr;
	const char* (*get_error)(void) = nullptr;

	bool load(const char* overridePath) {
		const char* path = (overridePath && overridePath[0]) ? overridePath : "libLTO.so";
		handle = ::dlopen(path, RTLD_LAZY | RTLD_LOCAL);
		if (!handle)
			handle = ::dlopen("libLTO.dylib", RTLD_LAZY | RTLD_LOCAL);
		if (!handle)
			return false;
		auto sym = [&](auto& fn, const char* name) {
			void* p = ::dlsym(handle, name);
			std::memcpy(&fn, &p, sizeof(p));
			return p != nullptr;
		};
		sym(cg_debug_opts, "lto_codegen_debug_options");
		sym(cg_optimize, "lto_codegen_optimize");
		sym(cg_compile_opt, "lto_codegen_compile_optimized");
		sym(cg_compile_opt_split, "lto_codegen_compile_optimized_split");
		return sym(mod_create, "lto_module_create_from_memory_with_path") &&
		       sym(mod_dispose, "lto_module_dispose") &&
		       sym(mod_get_num_syms, "lto_module_get_num_symbols") &&
		       sym(mod_get_sym_name, "lto_module_get_symbol_name") &&
		       sym(mod_get_sym_attr, "lto_module_get_symbol_attribute") &&
		       sym(cg_create, "lto_codegen_create") &&
		       sym(cg_dispose, "lto_codegen_dispose") &&
		       sym(cg_add_mod, "lto_codegen_add_module") &&
		       sym(cg_set_pic, "lto_codegen_set_pic_model") &&
		       sym(cg_preserve, "lto_codegen_add_must_preserve_symbol") &&
		       sym(cg_compile, "lto_codegen_compile") &&
		       sym(get_error, "lto_get_error_message");
	}
};

bool runFastLTO(Context& ctx) {
	if (ctx.isReloc)
		return ctx.fail("fast LTO -r uses ld64 fallback");
	if (ctx.opts->ltoCachePath() != nullptr)
		return ctx.fail("ThinLTO cache uses ld64 fallback");

	const uint64_t t0 = ctx.printStats ? mediocre::nowNs() : 0;
	LTOApi api;
	if (!api.load(ctx.opts->overridePathlibLTO()))
		return ctx.fail("libLTO unavailable");

	lto_code_gen_t cg = api.cg_create();
	if (!cg)
		return ctx.fail("lto_codegen_create failed");
	api.cg_set_pic(cg, (ctx.pie || ctx.isDylib) ? LTO_CODEGEN_PIC_MODEL_DYNAMIC : LTO_CODEGEN_PIC_MODEL_DYNAMIC_NO_PIC);
	// Only pass -threads=N when explicitly requested (parallel codegen hurts small module sets).
	if (api.cg_debug_opts && mediocre::config().ltoThreads > 0) {
		char opt[32];
		std::snprintf(opt, sizeof(opt), "-threads=%u", mediocre::config().ltoThreads);
		api.cg_debug_opts(cg, opt);
	}

	std::vector<lto_module_t> mods;
	mediocre::FlatMap<std::string_view, uint8_t, mediocre::StringViewHash, mediocre::StringViewEq> preserveSet;
	std::deque<std::string> ownedNames; // stable addresses for SSO string_views
	const bool hasExportFilter = ctx.opts->hasExportRestrictList();
	const bool preserveAllDefs = ctx.opts->allGlobalsAreDeadStripRoots() || hasExportFilter;

	size_t totalBitcodeBytes = 0;
	for (const auto& obj : ctx.objs) {
		if (!obj.isBitcode) {
			// Only symbols referenced (N_UNDF) by native objects need to be preserved from LTO.
			for (const auto& os : obj.syms) {
				if (os.isExtern && !os.name.empty() && (os.nType & mo::kNType) == mo::kNUndf)
					preserveSet.try_emplace(os.name, 1);
			}
			continue;
		}
		totalBitcodeBytes += obj.map.size;
		if (totalBitcodeBytes > (24u << 20)) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("large LTO image (>24 MiB bitcode) uses multi-pool ld64 branch islands");
		}
		lto_module_t m = api.mod_create(obj.map.data, obj.map.size, obj.displayPath.c_str());
		if (!m) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("lto module parse failed");
		}
		mods.push_back(m);
		if (api.cg_add_mod(cg, m)) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("lto_codegen_add_module failed");
		}
		if (preserveAllDefs) {
			unsigned n = api.mod_get_num_syms(m);
			for (unsigned i = 0; i < n; ++i) {
				auto attr = api.mod_get_sym_attr(m, i);
				unsigned scope = attr & LTO_SYMBOL_SCOPE_MASK;
				unsigned def = attr & LTO_SYMBOL_DEFINITION_MASK;
				if (def != LTO_SYMBOL_DEFINITION_UNDEFINED &&
				    (scope == LTO_SYMBOL_SCOPE_DEFAULT || scope == LTO_SYMBOL_SCOPE_DEFAULT_CAN_BE_HIDDEN)) {
					const char* nm = api.mod_get_sym_name(m, i);
					if (nm && nm[0]) {
						if (hasExportFilter && !ctx.opts->shouldExport(nm))
							continue;
						ownedNames.emplace_back(nm);
						preserveSet.try_emplace(ownedNames.back(), 1);
					}
				}
			}
		}
	}
	if (ctx.isExe && !ctx.entryName.empty())
		preserveSet.try_emplace(ctx.entryName, 1);
	for (const auto& kv : preserveSet) {
		std::string tmp(kv.first);
		api.cg_preserve(cg, tmp.c_str());
	}

	unsigned splitParts = 1;
	if (api.cg_compile_opt_split && api.cg_optimize) {
		if (const char* env = std::getenv("LD_MEDIOCRE_LTO_SPLIT")) {
			long v = std::strtol(env, nullptr, 10);
			if (v >= 1 && v <= 64)
				splitParts = static_cast<unsigned>(v);
		} else if (totalBitcodeBytes > (8u << 20)) {
			// Aim for large ~6 MiB bitcode partitions (staying safely under the 16 MiB
			// 24-bit scattered-relocation limit on 32-bit Mach-O despite uneven SplitModule).
			splitParts = static_cast<unsigned>(std::clamp<size_t>((totalBitcodeBytes + (6u << 20) - 1) / (6u << 20), 2, 32));
		}
	}

	const uint64_t tOpt0 = ctx.printStats ? mediocre::nowNs() : 0;
	uint64_t tCg0 = tOpt0;
	std::vector<std::pair<uint8_t*, size_t>> emittedObjs;
	size_t totalOutLen = 0;

	if (splitParts > 1 && api.cg_optimize && api.cg_compile_opt_split) {
		if (api.cg_optimize(cg)) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("lto_codegen_optimize failed");
		}
		tCg0 = ctx.printStats ? mediocre::nowNs() : 0;
		std::vector<const char*> paths(splitParts, nullptr);
		unsigned got = api.cg_compile_opt_split(cg, splitParts, paths.data());
		if (got == 0) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("lto_codegen_compile_optimized_split failed");
		}
		emittedObjs.reserve(got);
		bool readOk = true;
		for (unsigned i = 0; i < got; ++i) {
			int fd = ::open(paths[i], O_RDONLY);
			struct stat st{};
			if (fd < 0 || ::fstat(fd, &st) != 0 || st.st_size <= 0) {
				if (fd >= 0) ::close(fd);
				readOk = false;
				continue;
			}
			size_t sz = static_cast<size_t>(st.st_size);
			uint8_t* copy = static_cast<uint8_t*>(std::malloc(sz));
			size_t pos = 0;
			while (copy && pos < sz) {
				ssize_t r = ::read(fd, copy + pos, sz - pos);
				if (r <= 0) break;
				pos += static_cast<size_t>(r);
			}
			::close(fd);
			::unlink(paths[i]);
			if (!copy || pos != sz) {
				std::free(copy);
				readOk = false;
				continue;
			}
			emittedObjs.emplace_back(copy, sz);
			totalOutLen += sz;
		}
		for (auto mm : mods) api.mod_dispose(mm);
		api.cg_dispose(cg);
		if (!readOk || emittedObjs.empty()) {
			for (auto& eo : emittedObjs) std::free(eo.first);
			return ctx.fail("failed reading split LTO objects");
		}
	} else {
		size_t outLen = 0;
		const void* outObj = nullptr;
		if (api.cg_optimize && api.cg_compile_opt) {
			if (api.cg_optimize(cg)) {
				for (auto mm : mods) api.mod_dispose(mm);
				api.cg_dispose(cg);
				return ctx.fail("lto_codegen_optimize failed");
			}
			tCg0 = ctx.printStats ? mediocre::nowNs() : 0;
			outObj = api.cg_compile_opt(cg, &outLen);
		} else {
			outObj = api.cg_compile(cg, &outLen);
		}
		if (!outObj || outLen == 0) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("lto_codegen_compile failed");
		}
		uint8_t* copy = static_cast<uint8_t*>(std::malloc(outLen));
		if (!copy) {
			for (auto mm : mods) api.mod_dispose(mm);
			api.cg_dispose(cg);
			return ctx.fail("oom copying LTO object");
		}
		std::memcpy(copy, outObj, outLen);
		for (auto mm : mods) api.mod_dispose(mm);
		api.cg_dispose(cg);
		emittedObjs.emplace_back(copy, outLen);
		totalOutLen = outLen;
	}
	const uint64_t tCg1 = ctx.printStats ? mediocre::nowNs() : 0;

	for (size_t i = 0; i < emittedObjs.size(); ++i) {
		uint32_t newObjIdx = kInvalidIdx;
		std::string name = (emittedObjs.size() == 1) ? "lto.o" : ("lto.part" + std::to_string(i) + ".o");
		if (!parseObjectBuffer(ctx, emittedObjs[i].first, emittedObjs[i].second, name,
		                       static_cast<uint32_t>(ctx.objs.size()), false, newObjIdx)) {
			for (size_t j = i; j < emittedObjs.size(); ++j)
				std::free(emittedObjs[j].first);
			return false;
		}
		ctx.ownedMallocs.push_back(emittedObjs[i].first);
		if (ctx.objs[newObjIdx].hasCompactUnwind)
			ctx.hasCompactUnwind = true;
	}
	if (ctx.printStats) {
		std::fprintf(stderr, "  [fast] lto=%.2fms (prep=%.2fms opt=%.2fms cg=%.2fms parts=%zu obj=%zu B)\n",
		             (tCg1 - t0) / 1e6, (tOpt0 - t0) / 1e6, (tCg0 - tOpt0) / 1e6, (tCg1 - tCg0) / 1e6,
		             emittedObjs.size(), totalOutLen);
	}
	// Keep libLTO resident (LLVM registers exit-time handlers inside the DSO).
	return true;
}
#else
bool runFastLTO(Context& ctx) {
	return ctx.fail("LTO not enabled");
}
#endif

} // namespace fast
