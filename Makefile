CXX ?= clang++
CC  ?= clang
TEST_CC ?= $(CC)
AR  ?= llvm-ar
OPT ?= -O3
SANITIZE ?=
BUILD_DIR ?= build
PREFIX ?= /usr/local
TARGET := $(BUILD_DIR)/ld_mediocre
TEST_DIR := $(BUILD_DIR)/test

MULTIARCH   ?= 0
LTO         ?= 1
LLVM_CONFIG ?= llvm-config

EXTRA_DEFS := -D__DARWIN_UNIX03 -D__LITTLE_ENDIAN__=1 -DPROGRAM_PREFIX=\"\"
ifeq ($(MULTIARCH),1)
EXTRA_DEFS += -DLD_MEDIOCRE_MULTIARCH=1
endif

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
COMPAT_INC :=
else
COMPAT_INC := -Icompat
EXTRA_DEFS += -DHAVE_EXECINFO_H=1
endif

LTO_LDFLAGS := -ldl
ifeq ($(LTO),1)
LLVM_INC := $(shell $(LLVM_CONFIG) --includedir 2>/dev/null)
LLVM_LIB := $(shell $(LLVM_CONFIG) --libdir 2>/dev/null)
ifneq ($(LLVM_INC),)
EXTRA_DEFS += -DLTO_SUPPORT=1 -I$(LLVM_INC)
LTO_LDFLAGS := -Wl,-rpath,$(LLVM_LIB) -ldl
endif
endif

INCLUDES := \
	-Isrc \
	-Iinclude \
	$(COMPAT_INC) \
	-Isrc/abstraction \
	-Isrc/3rd \
	-Isrc/3rd/include \
	-Isrc/ld \
	-Isrc/ld/parsers \
	-Isrc/ld/passes \
	-Isrc/mach_o \
	-Isrc/fast

SAN_FLAGS := $(if $(SANITIZE),-fsanitize=$(SANITIZE) -fno-omit-frame-pointer -g,)
COMMON_FLAGS := $(OPT) $(SAN_FLAGS) -fno-strict-aliasing -Wno-error -Wno-deprecated-declarations -Wno-format-security -Wno-format $(EXTRA_DEFS) $(INCLUDES)
CXXFLAGS += -std=c++20 $(COMMON_FLAGS)
CFLAGS   += $(COMMON_FLAGS)
LDFLAGS  += -pthread $(SAN_FLAGS) $(LTO_LDFLAGS)

C_SRCS := $(sort $(wildcard src/3rd/*.c) src/ld/debugline.c src/ld/libcodedirectory.c)
CXX_SRCS := $(sort $(wildcard src/ld/*.cpp src/ld/code-sign-blobs/*.cpp src/ld/parsers/*.cpp src/ld/passes/*.cpp src/ld/passes/stubs/*.cpp src/mach_o/*.cpp src/fast/*.cpp))
OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(C_SRCS)) $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CXX_SRCS))
DEPS := $(OBJS:.o=.d)

.PHONY: all install clean test
all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

-include $(DEPS)

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/ld_mediocre

clean:
	rm -rf $(BUILD_DIR)

test: $(TARGET)
	@rm -rf $(TEST_DIR)
	@mkdir -p $(TEST_DIR)
	@printf '  TEST  version\n'
	@$(TARGET) -v 2>&1 | grep -q 'ld64-957.1'
	@printf '%s\n' -v > $(TEST_DIR)/ver.rsp
	@$(TARGET) @$(TEST_DIR)/ver.rsp 2>&1 | grep -q 'ld64-957.1'
	@printf 'int ext_add(int a, int b) { return a + b; }\n' > $(TEST_DIR)/b.c
	@printf '' > $(TEST_DIR)/empty.c
	@printf 'extern int ext_add(int, int);\nint unused_fn(void) { return 42; }\nint start(void) { return ext_add(2, 3); }\n' > $(TEST_DIR)/a.c
	@printf 'int dylib_fn(int x) { return x * 2; }\n' > $(TEST_DIR)/d.c
	@printf '_dylib_fn\n' > $(TEST_DIR)/exports.txt
	@printf 'extern int missing_sym(void);\nint start(void) { return missing_sym(); }\n' > $(TEST_DIR)/undef.c
	@printf '  TEST  compile fixtures\n'
	@$(TEST_CC) -target armv7-apple-ios6 -ffreestanding -fno-stack-protector -O2 -c $(TEST_DIR)/a.c -o $(TEST_DIR)/a.o
	@$(TEST_CC) -target armv7-apple-ios6 -ffreestanding -fno-stack-protector -O2 -c $(TEST_DIR)/b.c -o $(TEST_DIR)/b.o
	@$(TEST_CC) -target armv7-apple-ios6 -ffreestanding -fno-stack-protector -O2 -c $(TEST_DIR)/empty.c -o $(TEST_DIR)/empty.o
	@$(TEST_CC) -target armv7-apple-ios6 -ffreestanding -fno-stack-protector -O2 -c $(TEST_DIR)/d.c -o $(TEST_DIR)/d.o
	@$(TEST_CC) -target armv7-apple-ios6 -ffreestanding -fno-stack-protector -O2 -c $(TEST_DIR)/undef.c -o $(TEST_DIR)/undef.o
	@printf '  TEST  exe (default arch)\n'
	@$(TARGET) -static -e _start $(TEST_DIR)/a.o $(TEST_DIR)/b.o -o $(TEST_DIR)/exe
	@test -s $(TEST_DIR)/exe
	@printf '  TEST  dead_strip + no_uuid\n'
	@$(TARGET) -arch armv7 -static -dead_strip -no_uuid -e _start $(TEST_DIR)/a.o $(TEST_DIR)/b.o -o $(TEST_DIR)/exe_ds
	@test -s $(TEST_DIR)/exe_ds
	@printf '  TEST  relocatable (-r)\n'
	@$(TARGET) -arch armv7 -r $(TEST_DIR)/a.o $(TEST_DIR)/b.o -o $(TEST_DIR)/merged.o
	@test -s $(TEST_DIR)/merged.o
	@printf '  TEST  archive (.a)\n'
	@$(AR) rcs $(TEST_DIR)/libb.a $(TEST_DIR)/b.o $(TEST_DIR)/empty.o
	@$(TARGET) -arch armv7 -static -e _start $(TEST_DIR)/a.o $(TEST_DIR)/libb.a -o $(TEST_DIR)/exe_ar
	@test -s $(TEST_DIR)/exe_ar
	@printf '  TEST  empty archive member (-dead_strip)\n'
	@$(TARGET) -arch armv7 -static -dead_strip -e _start $(TEST_DIR)/a.o $(TEST_DIR)/empty.o $(TEST_DIR)/libb.a -o $(TEST_DIR)/exe_empty
	@test -s $(TEST_DIR)/exe_empty
	@printf '  TEST  undefined symbol error\n'
	@! $(TARGET) -arch armv7 -static -e _start $(TEST_DIR)/undef.o -o $(TEST_DIR)/exe_bad 2>/dev/null
	@printf '  TEST  no-mmap output\n'
	@$(TARGET) --mediocre-no-mmap --mediocre-threads 2 -arch armv7 -static -e _start $(TEST_DIR)/a.o $(TEST_DIR)/b.o -o $(TEST_DIR)/exe_nommap
	@test -s $(TEST_DIR)/exe_nommap
ifdef SDK
	@printf '  TEST  sdk exe\n'
	@printf '#include <stdio.h>\nint main(void) { puts("ok"); return 0; }\n' > $(TEST_DIR)/m.c
	@$(TEST_CC) -target armv7-apple-ios6 -isysroot $(SDK) -O2 -c $(TEST_DIR)/m.c -o $(TEST_DIR)/m.o
	@$(TARGET) -arch armv7 -iphoneos_version_min 6.0 -syslibroot $(SDK) -lSystem -e _main $(TEST_DIR)/m.o -o $(TEST_DIR)/sdk_exe
	@test -s $(TEST_DIR)/sdk_exe
	@printf '  TEST  sdk dylib + exports\n'
	@$(TARGET) -arch armv7 -dylib -iphoneos_version_min 6.0 -syslibroot $(SDK) -install_name /usr/lib/libtest.dylib -exported_symbols_list $(TEST_DIR)/exports.txt -lSystem $(TEST_DIR)/d.o -o $(TEST_DIR)/libtest.dylib
	@test -s $(TEST_DIR)/libtest.dylib
ifdef LIBLTO
	@printf '  TEST  lto full\n'
	@$(TEST_CC) -target armv7-apple-ios6 -isysroot $(SDK) -O2 -flto=full -c $(TEST_DIR)/m.c -o $(TEST_DIR)/m_lto.bc
	@LD_MEDIOCRE_LTO_LIB=$(LIBLTO) $(TARGET) -arch armv7 -iphoneos_version_min 6.0 -syslibroot $(SDK) -lSystem -e _main $(TEST_DIR)/m_lto.bc -o $(TEST_DIR)/sdk_lto
	@test -s $(TEST_DIR)/sdk_lto
	@printf '  TEST  lto thin\n'
	@$(TEST_CC) -target armv7-apple-ios6 -isysroot $(SDK) -O2 -flto=thin -c $(TEST_DIR)/m.c -o $(TEST_DIR)/m_thin.bc
	@LD_MEDIOCRE_LTO_LIB=$(LIBLTO) $(TARGET) -arch armv7 -iphoneos_version_min 6.0 -syslibroot $(SDK) -cache_path_lto $(TEST_DIR)/lto_cache -lSystem -e _main $(TEST_DIR)/m_thin.bc -o $(TEST_DIR)/sdk_thin
	@test -s $(TEST_DIR)/sdk_thin
endif
endif
	@printf '  PASS\n'
