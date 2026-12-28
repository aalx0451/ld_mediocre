#pragma once

#include <algorithm>
#include <atomic>
#include <bit>
#include <cassert>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/resource.h>
#endif

namespace mediocre {

struct Config {
    unsigned threads = 0;       // 0 = auto
    unsigned ltoThreads = 0;    // 0 = default (libLTO decides)
    bool useMmapOutput = true;
    bool printStats = false;
    bool armv7First = true;
    bool verbose = false;
    bool forceFast = false;
    bool forceClassic = false;
};

inline Config& config() noexcept {
    static Config cfg = [] {
        Config c;
        if (const char* t = std::getenv("LD_MEDIOCRE_THREADS")) {
            long v = std::strtol(t, nullptr, 10);
            if (v > 0 && v <= 256)
                c.threads = static_cast<unsigned>(v);
        }
        if (const char* lt = std::getenv("LD_MEDIOCRE_LTO_THREADS")) {
            long v = std::strtol(lt, nullptr, 10);
            if (v > 0 && v <= 256)
                c.ltoThreads = static_cast<unsigned>(v);
        }
        if (const char* nm = std::getenv("LD_MEDIOCRE_NO_MMAP")) {
            if (nm[0] != '\0' && nm[0] != '0')
                c.useMmapOutput = false;
        }
        if (const char* s = std::getenv("LD_MEDIOCRE_STATS")) {
            if (s[0] != '\0' && s[0] != '0')
                c.printStats = true;
        }
        if (const char* nf = std::getenv("LD_MEDIOCRE_NO_FAST")) {
            if (nf[0] != '\0' && nf[0] != '0')
                c.forceClassic = true;
        }
        return c;
    }();
    return cfg;
}

inline unsigned effectiveThreads() noexcept {
    if (config().threads > 0)
        return config().threads;
    unsigned hw = std::thread::hardware_concurrency();
    return hw > 0 ? hw : 1;
}

inline uint64_t nowNs() noexcept {
    struct timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

inline uint64_t getPeakRSSBytes() noexcept {
#if defined(__linux__)
    FILE* f = std::fopen("/proc/self/status", "r");
    if (!f)
        return 0;
    char line[256];
    uint64_t bytes = 0;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "VmHWM:", 6) == 0) {
            unsigned long long kb = 0;
            if (std::sscanf(line + 6, " %llu", &kb) == 1)
                bytes = kb * 1024ULL;
            break;
        }
    }
    std::fclose(f);
    return bytes;
#elif defined(__APPLE__)
    struct rusage ru{};
    if (::getrusage(RUSAGE_SELF, &ru) == 0)
        return static_cast<uint64_t>(ru.ru_maxrss);
    return 0;
#else
    return 0;
#endif
}

inline uint64_t getCurrentRSSBytes() noexcept {
#if defined(__linux__)
    FILE* f = std::fopen("/proc/self/statm", "r");
    if (!f)
        return 0;
    unsigned long long sizePages = 0, rssPages = 0;
    uint64_t bytes = 0;
    if (std::fscanf(f, "%llu %llu", &sizePages, &rssPages) == 2) {
        long ps = ::sysconf(_SC_PAGESIZE);
        bytes = rssPages * static_cast<uint64_t>(ps > 0 ? ps : 4096);
    }
    std::fclose(f);
    return bytes;
#else
    return getPeakRSSBytes();
#endif
}

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t hashBytes(const void* data, size_t len) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint64_t h = 0xcbf29ce484222325ULL ^ (len * 0x9e3779b97f4a7c15ULL);
    while (len >= 8) {
        uint64_t w;
        std::memcpy(&w, p, 8);
        h = (h ^ w) * 0x9e3779b97f4a7c15ULL;
        h ^= h >> 32;
        p += 8;
        len -= 8;
    }
    if (len > 0) {
        uint64_t tail = 0;
        std::memcpy(&tail, p, len);
        h = (h ^ tail) * 0x9e3779b97f4a7c15ULL;
    }
    return mix64(h);
}

struct DefaultHash {
    template <typename T>
    size_t operator()(const T& v) const noexcept {
        if constexpr (std::is_pointer_v<T>) {
            uintptr_t p = reinterpret_cast<uintptr_t>(v);
            return static_cast<size_t>(mix64(static_cast<uint64_t>(p >> 3)));
        } else if constexpr (std::is_integral_v<T> || std::is_enum_v<T>) {
            return static_cast<size_t>(mix64(static_cast<uint64_t>(v)));
        } else if constexpr (std::is_same_v<std::decay_t<T>, std::string_view>) {
            return static_cast<size_t>(hashBytes(v.data(), v.size()));
        } else {
            return static_cast<size_t>(mix64(std::hash<T>{}(v)));
        }
    }
};

struct CStringHash {
    size_t operator()(const char* s) const noexcept {
        return s ? static_cast<size_t>(hashBytes(s, std::strlen(s))) : 0;
    }
};

struct CStringEq {
    bool operator()(const char* a, const char* b) const noexcept {
        if (a == b)
            return true;
        if (!a || !b)
            return false;
        return std::strcmp(a, b) == 0;
    }
};

struct StringViewHash {
    size_t operator()(std::string_view s) const noexcept {
        return static_cast<size_t>(hashBytes(s.data(), s.size()));
    }
};

struct StringViewEq {
    bool operator()(std::string_view a, std::string_view b) const noexcept {
        return a == b;
    }
};

class Arena {
public:
    explicit Arena(size_t slabSize = 256 * 1024) : _slabSize(slabSize) {}
    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    ~Arena() {
        for (auto& slab : _slabs)
            std::free(slab.data);
    }

    void* allocate(size_t size, size_t align = alignof(std::max_align_t)) {
        if (size == 0)
            size = 1;
        align = std::max(align, size_t{1});
        if (_slabs.empty() || alignUp(_slabs.back().used, align) + size > _slabs.back().cap) {
            size_t cap = std::max(_slabSize, size + align);
            uint8_t* mem = static_cast<uint8_t*>(std::malloc(cap));
            if (!mem)
                throw std::bad_alloc();
            _slabs.push_back({mem, 0, cap});
        }
        Slab& s = _slabs.back();
        size_t off = alignUp(s.used, align);
        s.used = off + size;
        return s.data + off;
    }

    char* dup(std::string_view sv) {
        char* p = static_cast<char*>(allocate(sv.size() + 1, 1));
        if (!sv.empty())
            std::memcpy(p, sv.data(), sv.size());
        p[sv.size()] = '\0';
        return p;
    }

    char* dup(const char* s) {
        return s ? dup(std::string_view(s)) : nullptr;
    }

    template <typename T, typename... Args>
    T* make(Args&&... args) {
        void* p = allocate(sizeof(T), alignof(T));
        return ::new (p) T(std::forward<Args>(args)...);
    }

    size_t bytesAllocated() const noexcept {
        size_t total = 0;
        for (const auto& s : _slabs)
            total += s.used;
        return total;
    }

private:
    struct Slab {
        uint8_t* data;
        size_t used;
        size_t cap;
    };

    static size_t alignUp(size_t v, size_t a) noexcept {
        return (v + a - 1) & ~(a - 1);
    }

    size_t _slabSize;
    std::vector<Slab> _slabs;
};

namespace detail {
inline constexpr uint8_t kCtrlEmpty = 0x80;
inline constexpr uint8_t kCtrlDeleted = 0xFE;
inline constexpr uint8_t h2(size_t hash) noexcept {
    if constexpr (sizeof(size_t) >= 8)
        return static_cast<uint8_t>((hash >> 57) & 0x7F);
    else
        return static_cast<uint8_t>((hash >> 25) & 0x7F);
}
inline bool isOccupied(uint8_t c) noexcept {
    return (c & 0x80) == 0;
}
} // namespace detail

template <typename K, typename V, typename Hash = DefaultHash, typename Eq = std::equal_to<K>>
class FlatMap {
public:
    using key_type = K;
    using mapped_type = V;
    using value_type = std::pair<const K, V>;
    using size_type = size_t;
    using Slot = std::pair<K, V>;

    class iterator {
    public:
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        using value_type = std::pair<const K, V>;
        using pointer = value_type*;
        using reference = value_type&;

        iterator() = default;
        reference operator*() const noexcept {
            return *reinterpret_cast<pointer>(_slots + _idx);
        }
        pointer operator->() const noexcept {
            return reinterpret_cast<pointer>(_slots + _idx);
        }
        iterator& operator++() noexcept {
            ++_idx;
            advance();
            return *this;
        }
        iterator operator++(int) noexcept {
            iterator tmp = *this;
            ++(*this);
            return tmp;
        }
        bool operator==(const iterator& o) const noexcept { return _idx == o._idx && _slots == o._slots; }
        bool operator!=(const iterator& o) const noexcept { return !(*this == o); }

    private:
        friend class FlatMap;
        friend class const_iterator;
        iterator(const uint8_t* ctrl, std::pair<K, V>* slots, size_t idx, size_t cap) noexcept
            : _ctrl(ctrl), _slots(slots), _idx(idx), _cap(cap) {
            advance();
        }
        void advance() noexcept {
            while (_idx < _cap && !detail::isOccupied(_ctrl[_idx]))
                ++_idx;
        }
        const uint8_t* _ctrl = nullptr;
        std::pair<K, V>* _slots = nullptr;
        size_t _idx = 0;
        size_t _cap = 0;
    };

    class const_iterator {
    public:
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        using value_type = const std::pair<const K, V>;
        using pointer = value_type*;
        using reference = value_type&;

        const_iterator() = default;
        const_iterator(const iterator& it) noexcept
            : _ctrl(it._ctrl), _slots(it._slots), _idx(it._idx), _cap(it._cap) {}

        reference operator*() const noexcept {
            return *reinterpret_cast<pointer>(_slots + _idx);
        }
        pointer operator->() const noexcept {
            return reinterpret_cast<pointer>(_slots + _idx);
        }
        const_iterator& operator++() noexcept {
            ++_idx;
            advance();
            return *this;
        }
        const_iterator operator++(int) noexcept {
            const_iterator tmp = *this;
            ++(*this);
            return tmp;
        }
        bool operator==(const const_iterator& o) const noexcept { return _idx == o._idx && _slots == o._slots; }
        bool operator!=(const const_iterator& o) const noexcept { return !(*this == o); }

    private:
        friend class FlatMap;
        const_iterator(const uint8_t* ctrl, const std::pair<K, V>* slots, size_t idx, size_t cap) noexcept
            : _ctrl(ctrl), _slots(slots), _idx(idx), _cap(cap) {
            advance();
        }
        void advance() noexcept {
            while (_idx < _cap && !detail::isOccupied(_ctrl[_idx]))
                ++_idx;
        }
        const uint8_t* _ctrl = nullptr;
        const std::pair<K, V>* _slots = nullptr;
        size_t _idx = 0;
        size_t _cap = 0;
    };

    FlatMap() = default;
    explicit FlatMap(size_t initialReserve, Hash h = Hash(), Eq eq = Eq())
        : _hash(std::move(h)), _eq(std::move(eq)) {
        if (initialReserve > 0)
            reserve(initialReserve);
    }

    FlatMap(const FlatMap& other) : _hash(other._hash), _eq(other._eq) {
        if (other._size == 0)
            return;
        rehash(other._cap);
        for (size_t i = 0; i < other._cap; ++i) {
            if (detail::isOccupied(other._ctrl[i])) {
                _ctrl[i] = other._ctrl[i];
                ::new (_slots + i) Slot(other._slots[i]);
            }
        }
        _size = other._size;
        _growthLeft = other._cap * 3 / 4 - _size;
    }

    FlatMap(FlatMap&& other) noexcept
        : _ctrl(other._ctrl), _slots(other._slots), _cap(other._cap),
          _size(other._size), _growthLeft(other._growthLeft),
          _hash(std::move(other._hash)), _eq(std::move(other._eq)) {
        other._ctrl = nullptr;
        other._slots = nullptr;
        other._cap = 0;
        other._size = 0;
        other._growthLeft = 0;
    }

    FlatMap& operator=(const FlatMap& other) {
        if (this != &other) {
            FlatMap tmp(other);
            swap(tmp);
        }
        return *this;
    }

    FlatMap& operator=(FlatMap&& other) noexcept {
        if (this != &other) {
            destroy();
            _ctrl = other._ctrl;
            _slots = other._slots;
            _cap = other._cap;
            _size = other._size;
            _growthLeft = other._growthLeft;
            _hash = std::move(other._hash);
            _eq = std::move(other._eq);
            other._ctrl = nullptr;
            other._slots = nullptr;
            other._cap = 0;
            other._size = 0;
            other._growthLeft = 0;
        }
        return *this;
    }

    ~FlatMap() { destroy(); }

    void swap(FlatMap& o) noexcept {
        std::swap(_ctrl, o._ctrl);
        std::swap(_slots, o._slots);
        std::swap(_cap, o._cap);
        std::swap(_size, o._size);
        std::swap(_growthLeft, o._growthLeft);
        std::swap(_hash, o._hash);
        std::swap(_eq, o._eq);
    }

    bool empty() const noexcept { return _size == 0; }
    size_t size() const noexcept { return _size; }
    size_t bucket_count() const noexcept { return _cap; }
    size_t memoryBytes() const noexcept { return _cap * (1 + sizeof(Slot)); }

    void reserve(size_t n) {
        size_t needed = n + (n / 3) + 1;
        size_t cap = std::bit_ceil(std::max<size_t>(needed, 16));
        if (cap > _cap)
            rehash(cap);
    }

    void resize(size_t n) { reserve(n); }

    void clear() noexcept {
        if (_cap == 0)
            return;
        if constexpr (!std::is_trivially_destructible_v<Slot>) {
            for (size_t i = 0; i < _cap; ++i) {
                if (detail::isOccupied(_ctrl[i]))
                    _slots[i].~Slot();
            }
        }
        std::memset(_ctrl, detail::kCtrlEmpty, _cap);
        _size = 0;
        _growthLeft = _cap * 3 / 4;
    }

    iterator begin() noexcept { return iterator(_ctrl, _slots, 0, _cap); }
    iterator end() noexcept { return iterator(_ctrl, _slots, _cap, _cap); }
    const_iterator begin() const noexcept { return const_iterator(_ctrl, _slots, 0, _cap); }
    const_iterator end() const noexcept { return const_iterator(_ctrl, _slots, _cap, _cap); }
    const_iterator cbegin() const noexcept { return begin(); }
    const_iterator cend() const noexcept { return end(); }

    iterator find(const K& key) noexcept {
        size_t idx = findIndex(key);
        return idx == npos ? end() : iterator(_ctrl, _slots, idx, _cap);
    }

    const_iterator find(const K& key) const noexcept {
        size_t idx = findIndex(key);
        return idx == npos ? end() : const_iterator(_ctrl, _slots, idx, _cap);
    }

    size_t count(const K& key) const noexcept { return findIndex(key) != npos ? 1 : 0; }
    bool contains(const K& key) const noexcept { return findIndex(key) != npos; }

    V lookup(const K& key) const noexcept {
        size_t idx = findIndex(key);
        return idx == npos ? V{} : _slots[idx].second;
    }

    V& at(const K& key) {
        size_t idx = findIndex(key);
        if (idx == npos)
            throw std::out_of_range("FlatMap::at");
        return _slots[idx].second;
    }

    const V& at(const K& key) const {
        size_t idx = findIndex(key);
        if (idx == npos)
            throw std::out_of_range("FlatMap::at");
        return _slots[idx].second;
    }

    template <typename... Args>
    std::pair<iterator, bool> try_emplace(const K& key, Args&&... args) {
        auto [idx, tag, inserted] = prepareInsert(key);
        if (inserted) {
            _ctrl[idx] = tag;
            ::new (_slots + idx) Slot(std::piecewise_construct,
                                      std::forward_as_tuple(key),
                                      std::forward_as_tuple(std::forward<Args>(args)...));
            ++_size;
        }
        return {iterator(_ctrl, _slots, idx, _cap), inserted};
    }

    template <typename... Args>
    std::pair<iterator, bool> try_emplace(K&& key, Args&&... args) {
        auto [idx, tag, inserted] = prepareInsert(key);
        if (inserted) {
            _ctrl[idx] = tag;
            ::new (_slots + idx) Slot(std::piecewise_construct,
                                      std::forward_as_tuple(std::move(key)),
                                      std::forward_as_tuple(std::forward<Args>(args)...));
            ++_size;
        }
        return {iterator(_ctrl, _slots, idx, _cap), inserted};
    }

    std::pair<iterator, bool> insert(const value_type& kv) {
        return try_emplace(kv.first, kv.second);
    }

    template <typename P, typename = std::enable_if_t<std::is_constructible_v<Slot, P&&>>>
    std::pair<iterator, bool> insert(P&& kv) {
        Slot tmp(std::forward<P>(kv));
        return try_emplace(std::move(tmp.first), std::move(tmp.second));
    }

    template <typename P>
    std::pair<iterator, bool> emplace(P&& p) {
        return try_emplace(std::forward<P>(p).first, std::forward<P>(p).second);
    }

    template <typename KK, typename VV>
    std::pair<iterator, bool> emplace(KK&& k, VV&& v) {
        return try_emplace(std::forward<KK>(k), std::forward<VV>(v));
    }

    V& operator[](const K& key) {
        return try_emplace(key).first->second;
    }

    V& operator[](K&& key) {
        return try_emplace(std::move(key)).first->second;
    }

    bool erase(const K& key) noexcept {
        size_t idx = findIndex(key);
        if (idx == npos)
            return false;
        eraseIndex(idx);
        return true;
    }

    iterator erase(iterator it) noexcept {
        size_t idx = it._idx;
        eraseIndex(idx);
        return iterator(_ctrl, _slots, idx + 1, _cap);
    }

    template <typename Pred>
    size_t erase_if(Pred&& pred) {
        size_t removed = 0;
        for (size_t i = 0; i < _cap; ++i) {
            if (detail::isOccupied(_ctrl[i]) &&
                pred(*reinterpret_cast<std::pair<const K, V>*>(_slots + i))) {
                eraseIndex(i);
                ++removed;
            }
        }
        return removed;
    }

private:
    static constexpr size_t npos = ~size_t{0};

    void destroy() noexcept {
        if (_cap == 0)
            return;
        if constexpr (!std::is_trivially_destructible_v<Slot>) {
            for (size_t i = 0; i < _cap; ++i) {
                if (detail::isOccupied(_ctrl[i]))
                    _slots[i].~Slot();
            }
        }
        std::free(_ctrl);
        std::free(_slots);
        _ctrl = nullptr;
        _slots = nullptr;
        _cap = 0;
        _size = 0;
        _growthLeft = 0;
    }

    size_t findIndex(const K& key) const noexcept {
        if (_size == 0)
            return npos;
        size_t h = _hash(key);
        uint8_t tag = detail::h2(h);
        size_t mask = _cap - 1;
        size_t idx = h & mask;
        while (true) {
            uint8_t c = _ctrl[idx];
            if (c == tag && _eq(_slots[idx].first, key))
                return idx;
            if (c == detail::kCtrlEmpty)
                return npos;
            idx = (idx + 1) & mask;
        }
    }

    struct InsertPos {
        size_t idx;
        uint8_t tag;
        bool inserted;
    };

    InsertPos prepareInsert(const K& key) {
        if (_cap == 0)
            rehash(16);
        else if (_growthLeft == 0)
            rehash((_size * 2 >= _cap) ? (_cap * 2) : _cap);

        size_t h = _hash(key);
        uint8_t tag = detail::h2(h);
        size_t mask = _cap - 1;
        size_t idx = h & mask;
        size_t firstDel = npos;
        while (true) {
            uint8_t c = _ctrl[idx];
            if (c == tag && _eq(_slots[idx].first, key))
                return {idx, tag, false};
            if (c == detail::kCtrlEmpty) {
                if (firstDel != npos)
                    return {firstDel, tag, true};
                --_growthLeft;
                return {idx, tag, true};
            }
            if (c == detail::kCtrlDeleted && firstDel == npos)
                firstDel = idx;
            idx = (idx + 1) & mask;
        }
    }

    void eraseIndex(size_t idx) noexcept {
        if constexpr (!std::is_trivially_destructible_v<Slot>)
            _slots[idx].~Slot();
        size_t mask = _cap - 1;
        if (_ctrl[(idx + 1) & mask] == detail::kCtrlEmpty) {
            _ctrl[idx] = detail::kCtrlEmpty;
            ++_growthLeft;
        } else {
            _ctrl[idx] = detail::kCtrlDeleted;
        }
        --_size;
    }

    void rehash(size_t newCap) {
        newCap = std::bit_ceil(std::max<size_t>(newCap, 16));
        uint8_t* newCtrl = static_cast<uint8_t*>(std::malloc(newCap));
        Slot* newSlots = static_cast<Slot*>(std::malloc(newCap * sizeof(Slot)));
        if (!newCtrl || !newSlots) {
            std::free(newCtrl);
            std::free(newSlots);
            throw std::bad_alloc();
        }
        std::memset(newCtrl, detail::kCtrlEmpty, newCap);

        size_t mask = newCap - 1;
        if (_cap > 0) {
            for (size_t i = 0; i < _cap; ++i) {
                if (!detail::isOccupied(_ctrl[i]))
                    continue;
                size_t h = _hash(_slots[i].first);
                uint8_t tag = detail::h2(h);
                size_t idx = h & mask;
                while (newCtrl[idx] != detail::kCtrlEmpty)
                    idx = (idx + 1) & mask;
                newCtrl[idx] = tag;
                ::new (newSlots + idx) Slot(std::move(_slots[i]));
                if constexpr (!std::is_trivially_destructible_v<Slot>)
                    _slots[i].~Slot();
            }
            std::free(_ctrl);
            std::free(_slots);
        }

        _ctrl = newCtrl;
        _slots = newSlots;
        _cap = newCap;
        _growthLeft = _cap * 3 / 4 - _size;
    }

    uint8_t* _ctrl = nullptr;
    Slot* _slots = nullptr;
    size_t _cap = 0;
    size_t _size = 0;
    size_t _growthLeft = 0;
    [[no_unique_address]] Hash _hash{};
    [[no_unique_address]] Eq _eq{};
};

template <typename K, typename Hash = DefaultHash, typename Eq = std::equal_to<K>>
class FlatSet {
public:
    using key_type = K;
    using value_type = K;
    using size_type = size_t;

    class iterator {
    public:
        using iterator_category = std::forward_iterator_tag;
        using difference_type = std::ptrdiff_t;
        using value_type = const K;
        using pointer = const K*;
        using reference = const K&;

        iterator() = default;
        reference operator*() const noexcept { return _keys[_idx]; }
        pointer operator->() const noexcept { return _keys + _idx; }
        iterator& operator++() noexcept {
            ++_idx;
            advance();
            return *this;
        }
        iterator operator++(int) noexcept {
            iterator tmp = *this;
            ++(*this);
            return tmp;
        }
        bool operator==(const iterator& o) const noexcept { return _idx == o._idx && _keys == o._keys; }
        bool operator!=(const iterator& o) const noexcept { return !(*this == o); }

    private:
        friend class FlatSet;
        iterator(const uint8_t* ctrl, const K* keys, size_t idx, size_t cap) noexcept
            : _ctrl(ctrl), _keys(keys), _idx(idx), _cap(cap) {
            advance();
        }
        void advance() noexcept {
            while (_idx < _cap && !detail::isOccupied(_ctrl[_idx]))
                ++_idx;
        }
        const uint8_t* _ctrl = nullptr;
        const K* _keys = nullptr;
        size_t _idx = 0;
        size_t _cap = 0;
    };
    using const_iterator = iterator;

    FlatSet() = default;
    explicit FlatSet(size_t initialReserve, Hash h = Hash(), Eq eq = Eq())
        : _hash(std::move(h)), _eq(std::move(eq)) {
        if (initialReserve > 0)
            reserve(initialReserve);
    }

    FlatSet(const FlatSet& other) : _hash(other._hash), _eq(other._eq) {
        if (other._size == 0)
            return;
        rehash(other._cap);
        for (size_t i = 0; i < other._cap; ++i) {
            if (detail::isOccupied(other._ctrl[i])) {
                _ctrl[i] = other._ctrl[i];
                ::new (_keys + i) K(other._keys[i]);
            }
        }
        _size = other._size;
        _growthLeft = other._cap * 3 / 4 - _size;
    }

    FlatSet(FlatSet&& other) noexcept
        : _ctrl(other._ctrl), _keys(other._keys), _cap(other._cap),
          _size(other._size), _growthLeft(other._growthLeft),
          _hash(std::move(other._hash)), _eq(std::move(other._eq)) {
        other._ctrl = nullptr;
        other._keys = nullptr;
        other._cap = 0;
        other._size = 0;
        other._growthLeft = 0;
    }

    FlatSet& operator=(const FlatSet& other) {
        if (this != &other) {
            FlatSet tmp(other);
            swap(tmp);
        }
        return *this;
    }

    FlatSet& operator=(FlatSet&& other) noexcept {
        if (this != &other) {
            destroy();
            _ctrl = other._ctrl;
            _keys = other._keys;
            _cap = other._cap;
            _size = other._size;
            _growthLeft = other._growthLeft;
            _hash = std::move(other._hash);
            _eq = std::move(other._eq);
            other._ctrl = nullptr;
            other._keys = nullptr;
            other._cap = 0;
            other._size = 0;
            other._growthLeft = 0;
        }
        return *this;
    }

    ~FlatSet() { destroy(); }

    void swap(FlatSet& o) noexcept {
        std::swap(_ctrl, o._ctrl);
        std::swap(_keys, o._keys);
        std::swap(_cap, o._cap);
        std::swap(_size, o._size);
        std::swap(_growthLeft, o._growthLeft);
        std::swap(_hash, o._hash);
        std::swap(_eq, o._eq);
    }

    bool empty() const noexcept { return _size == 0; }
    size_t size() const noexcept { return _size; }
    size_t memoryBytes() const noexcept { return _cap * (1 + sizeof(K)); }

    void reserve(size_t n) {
        size_t needed = n + (n / 3) + 1;
        size_t cap = std::bit_ceil(std::max<size_t>(needed, 16));
        if (cap > _cap)
            rehash(cap);
    }

    void resize(size_t n) { reserve(n); }

    void clear() noexcept {
        if (_cap == 0)
            return;
        if constexpr (!std::is_trivially_destructible_v<K>) {
            for (size_t i = 0; i < _cap; ++i) {
                if (detail::isOccupied(_ctrl[i]))
                    _keys[i].~K();
            }
        }
        std::memset(_ctrl, detail::kCtrlEmpty, _cap);
        _size = 0;
        _growthLeft = _cap * 3 / 4;
    }

    iterator begin() const noexcept { return iterator(_ctrl, _keys, 0, _cap); }
    iterator end() const noexcept { return iterator(_ctrl, _keys, _cap, _cap); }
    iterator cbegin() const noexcept { return begin(); }
    iterator cend() const noexcept { return end(); }

    iterator find(const K& key) const noexcept {
        size_t idx = findIndex(key);
        return idx == npos ? end() : iterator(_ctrl, _keys, idx, _cap);
    }

    size_t count(const K& key) const noexcept { return findIndex(key) != npos ? 1 : 0; }
    bool contains(const K& key) const noexcept { return findIndex(key) != npos; }

    std::pair<iterator, bool> insert(const K& key) {
        auto [idx, tag, inserted] = prepareInsert(key);
        if (inserted) {
            _ctrl[idx] = tag;
            ::new (_keys + idx) K(key);
            ++_size;
        }
        return {iterator(_ctrl, _keys, idx, _cap), inserted};
    }

    std::pair<iterator, bool> insert(K&& key) {
        auto [idx, tag, inserted] = prepareInsert(key);
        if (inserted) {
            _ctrl[idx] = tag;
            ::new (_keys + idx) K(std::move(key));
            ++_size;
        }
        return {iterator(_ctrl, _keys, idx, _cap), inserted};
    }

    template <typename InputIt>
    void insert(InputIt first, InputIt last) {
        for (; first != last; ++first)
            insert(*first);
    }

    bool erase(const K& key) noexcept {
        size_t idx = findIndex(key);
        if (idx == npos)
            return false;
        eraseIndex(idx);
        return true;
    }

    iterator erase(iterator it) noexcept {
        size_t idx = it._idx;
        eraseIndex(idx);
        return iterator(_ctrl, _keys, idx + 1, _cap);
    }

private:
    static constexpr size_t npos = ~size_t{0};

    void eraseIndex(size_t idx) noexcept {
        if constexpr (!std::is_trivially_destructible_v<K>)
            _keys[idx].~K();
        size_t mask = _cap - 1;
        if (_ctrl[(idx + 1) & mask] == detail::kCtrlEmpty) {
            _ctrl[idx] = detail::kCtrlEmpty;
            ++_growthLeft;
        } else {
            _ctrl[idx] = detail::kCtrlDeleted;
        }
        --_size;
    }

    void destroy() noexcept {
        if (_cap == 0)
            return;
        if constexpr (!std::is_trivially_destructible_v<K>) {
            for (size_t i = 0; i < _cap; ++i) {
                if (detail::isOccupied(_ctrl[i]))
                    _keys[i].~K();
            }
        }
        std::free(_ctrl);
        std::free(_keys);
        _ctrl = nullptr;
        _keys = nullptr;
        _cap = 0;
        _size = 0;
        _growthLeft = 0;
    }

    size_t findIndex(const K& key) const noexcept {
        if (_size == 0)
            return npos;
        size_t h = _hash(key);
        uint8_t tag = detail::h2(h);
        size_t mask = _cap - 1;
        size_t idx = h & mask;
        while (true) {
            uint8_t c = _ctrl[idx];
            if (c == tag && _eq(_keys[idx], key))
                return idx;
            if (c == detail::kCtrlEmpty)
                return npos;
            idx = (idx + 1) & mask;
        }
    }

    struct InsertPos {
        size_t idx;
        uint8_t tag;
        bool inserted;
    };

    InsertPos prepareInsert(const K& key) {
        if (_cap == 0)
            rehash(16);
        else if (_growthLeft == 0)
            rehash((_size * 2 >= _cap) ? (_cap * 2) : _cap);

        size_t h = _hash(key);
        uint8_t tag = detail::h2(h);
        size_t mask = _cap - 1;
        size_t idx = h & mask;
        size_t firstDel = npos;
        while (true) {
            uint8_t c = _ctrl[idx];
            if (c == tag && _eq(_keys[idx], key))
                return {idx, tag, false};
            if (c == detail::kCtrlEmpty) {
                if (firstDel != npos)
                    return {firstDel, tag, true};
                --_growthLeft;
                return {idx, tag, true};
            }
            if (c == detail::kCtrlDeleted && firstDel == npos)
                firstDel = idx;
            idx = (idx + 1) & mask;
        }
    }

    void rehash(size_t newCap) {
        newCap = std::bit_ceil(std::max<size_t>(newCap, 16));
        uint8_t* newCtrl = static_cast<uint8_t*>(std::malloc(newCap));
        K* newKeys = static_cast<K*>(std::malloc(newCap * sizeof(K)));
        if (!newCtrl || !newKeys) {
            std::free(newCtrl);
            std::free(newKeys);
            throw std::bad_alloc();
        }
        std::memset(newCtrl, detail::kCtrlEmpty, newCap);

        size_t mask = newCap - 1;
        if (_cap > 0) {
            for (size_t i = 0; i < _cap; ++i) {
                if (!detail::isOccupied(_ctrl[i]))
                    continue;
                size_t h = _hash(_keys[i]);
                uint8_t tag = detail::h2(h);
                size_t idx = h & mask;
                while (newCtrl[idx] != detail::kCtrlEmpty)
                    idx = (idx + 1) & mask;
                newCtrl[idx] = tag;
                ::new (newKeys + idx) K(std::move(_keys[i]));
                if constexpr (!std::is_trivially_destructible_v<K>)
                    _keys[i].~K();
            }
            std::free(_ctrl);
            std::free(_keys);
        }

        _ctrl = newCtrl;
        _keys = newKeys;
        _cap = newCap;
        _growthLeft = _cap * 3 / 4 - _size;
    }

    uint8_t* _ctrl = nullptr;
    K* _keys = nullptr;
    size_t _cap = 0;
    size_t _size = 0;
    size_t _growthLeft = 0;
    [[no_unique_address]] Hash _hash{};
    [[no_unique_address]] Eq _eq{};
};

class ThreadPool {
public:
    static ThreadPool& instance() {
        static ThreadPool pool;
        return pool;
    }

    void parallelFor(size_t count, const std::function<void(size_t)>& fn) {
        if (count == 0)
            return;
        unsigned desired = effectiveThreads();
        if (count == 1 || desired <= 1) {
            for (size_t i = 0; i < count; ++i)
                fn(i);
            return;
        }
        if (inWorkerFlag()) {
            for (size_t i = 0; i < count; ++i)
                fn(i);
            return;
        }

        ensureStarted(desired);
        {
            std::lock_guard<std::mutex> lock(_mu);
            _fn = &fn;
            _count = count;
            _next.store(0, std::memory_order_relaxed);
            _remaining.store(_started, std::memory_order_relaxed);
            ++_epoch;
        }
        _cvWork.notify_all();

        inWorkerFlag() = true;
        runWork();
        inWorkerFlag() = false;

        std::unique_lock<std::mutex> lock(_mu);
        _cvDone.wait(lock, [this] { return _remaining.load(std::memory_order_acquire) == 0; });
        _fn = nullptr;
    }

private:
    static bool& inWorkerFlag() noexcept {
        static thread_local bool flag = false;
        return flag;
    }

    ThreadPool() = default;
    ~ThreadPool() {
        std::lock_guard<std::mutex> lock(_mu);
        _stopping = true;
        _cvWork.notify_all();
    }

    void ensureStarted(unsigned desired) {
        if (_started >= desired)
            return;
        std::lock_guard<std::mutex> lock(_mu);
        if (_started >= desired)
            return;
        constexpr size_t kStackSize = (sizeof(void*) == 4) ? (1 * 1024 * 1024) : (2 * 1024 * 1024);
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, kStackSize);
        for (unsigned t = _started; t < desired; ++t) {
            pthread_t tid{};
            if (pthread_create(&tid, &attr, &ThreadPool::workerEntry, this) == 0)
                _threads.push_back(tid);
        }
        pthread_attr_destroy(&attr);
        _started = static_cast<unsigned>(_threads.size()) + 1;
    }

    static void* workerEntry(void* arg) {
        static_cast<ThreadPool*>(arg)->workerLoop();
        return nullptr;
    }

    void workerLoop() {
        inWorkerFlag() = true;
        uint64_t seenEpoch = 0;
        while (true) {
            std::unique_lock<std::mutex> lock(_mu);
            _cvWork.wait(lock, [&] { return _stopping || _epoch != seenEpoch; });
            if (_stopping)
                return;
            seenEpoch = _epoch;
            lock.unlock();
            runWork();
        }
    }

    void runWork() {
        while (true) {
            size_t i = _next.fetch_add(1, std::memory_order_relaxed);
            if (i >= _count)
                break;
            (*_fn)(i);
        }
        if (_remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            std::lock_guard<std::mutex> lock(_mu);
            _cvDone.notify_one();
        }
    }

    std::mutex _mu;
    std::condition_variable _cvWork;
    std::condition_variable _cvDone;
    std::vector<pthread_t> _threads;
    unsigned _started = 1; // main thread counts as 1
    bool _stopping = false;
    uint64_t _epoch = 0;
    size_t _count = 0;
    const std::function<void(size_t)>* _fn = nullptr;
    std::atomic<size_t> _next{0};
    std::atomic<unsigned> _remaining{0};
};

inline void parallelFor(size_t count, const std::function<void(size_t)>& fn) {
    ThreadPool::instance().parallelFor(count, fn);
}

inline void runTasks(std::initializer_list<std::function<void()>> tasks) {
    std::vector<std::function<void()>> list(tasks);
    parallelFor(list.size(), [&](size_t i) { list[i](); });
}

inline void generateRandomUUID(uint8_t out[16]) noexcept {
    int fd = ::open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd >= 0) {
        while (got < 16) {
            ssize_t r = ::read(fd, out + got, 16 - got);
            if (r <= 0)
                break;
            got += static_cast<size_t>(r);
        }
        ::close(fd);
    }
    if (got < 16) {
        uint64_t a = mix64(nowNs() ^ static_cast<uint64_t>(::getpid()));
        uint64_t b = mix64(a ^ reinterpret_cast<uintptr_t>(out));
        std::memcpy(out, &a, 8);
        std::memcpy(out + 8, &b, 8);
    }
    out[6] = static_cast<uint8_t>((out[6] & 0x0F) | 0x40);
    out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
}

inline void formatUUID(const uint8_t u[16], char out[37], bool upper = true) noexcept {
    const char* fmt = upper
        ? "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X"
        : "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x";
    std::snprintf(out, 37, fmt,
                  u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                  u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

} // namespace mediocre
