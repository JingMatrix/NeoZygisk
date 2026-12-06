#include "elf_parser.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>

namespace ElfParser {
namespace {
bool fits(uint64_t offset, uint64_t size, uint64_t total) {
    // Check the range without adding offset and size, which could overflow.
    return offset <= total && size <= total - offset;
}
bool named(const char* table, size_t length, uint32_t offset, std::string_view name) {
    return offset < length && name.size() < length - offset &&
           memcmp(table + offset, name.data(), name.size()) == 0 &&
           table[offset + name.size()] == '\0';
}
}  // namespace

// Helper to calculate a pointer to a location within the mapped ELF file.
template <typename T>
static T* pointer_at(void* map_base, ElfW(Off) offset) {
    return reinterpret_cast<T*>(reinterpret_cast<uintptr_t>(map_base) + offset);
}

ElfImage::ElfImage(std::string_view library_name) {
    if (!findLoadedLibraryInfo(library_name)) {
        // If the library is not loaded in the process, we cannot proceed.
        return;
    }
    mapFile();
}

ElfImage::ElfImage(std::string_view path, uintptr_t mapping_base)
    : library_path_(path), base_address_(reinterpret_cast<void*>(mapping_base)) {
    mapFile();
}

ElfImage::ElfImage(std::string_view path, uintptr_t mapping_base, dev_t dev, ino_t inode)
    : library_path_(path),
      base_address_(reinterpret_cast<void*>(mapping_base)),
      expected_dev_(dev),
      expected_inode_(inode) {
    mapFile();
}

bool ElfImage::inFile(uint64_t offset, uint64_t length) const {
    return map_size_ >= 0 && fits(offset, length, static_cast<uint64_t>(map_size_));
}

std::optional<uint64_t> ElfImage::fileOffset(ElfW(Addr) address, size_t size,
                                             bool executable) const {
    if (!phdr_) return std::nullopt;
    // Convert an ELF virtual address to a file offset using the containing LOAD segment.
    // Within that segment, the difference from p_vaddr is also the difference from p_offset.
    // We use p_filesz rather than p_memsz because the zero-filled tail of a LOAD segment
    // exists in memory but has no corresponding bytes in the file.
    for (size_t i = 0; i < header_->e_phnum; ++i) {
        const auto& ph = phdr_[i];
        if (ph.p_type != PT_LOAD || (executable && !(ph.p_flags & PF_X)) || address < ph.p_vaddr)
            continue;
        const uint64_t relative = address - ph.p_vaddr;
        if (fits(relative, size, ph.p_filesz) && inFile(ph.p_offset + relative, size))
            return ph.p_offset + relative;
    }
    return std::nullopt;
}

bool ElfImage::initHash(const uint32_t* hash, size_t available, bool gnu) {
    if (reinterpret_cast<uintptr_t>(hash) % alignof(uint32_t) || available < (gnu ? 16U : 8U))
        return false;
    if (!gnu) {
        // The System V hash table starts with nbucket and nchain, followed by
        // the bucket and chain arrays. nchain also gives the number of dynamic symbols.
        const size_t buckets = hash[0], chains = hash[1];
        if (!buckets || !chains || buckets > (available - 8) / 4 ||
            chains > (available - 8) / 4 - buckets)
            return false;
        nbucket_ = buckets;
        bucket_ = const_cast<uint32_t*>(hash + 2);
        chain_ = bucket_ + buckets;
        chain_count_ = chains;
        if (!dynsym_count_) dynsym_count_ = chains;
        return true;
    }
    // The GNU hash table has a four-word header followed by the Bloom filter,
    // buckets and chains. Bloom words have the ELF address width, while buckets
    // and chains are always 32-bit words.
    const size_t buckets = hash[0], start = hash[1], bloom = hash[2];
    if (!buckets || !bloom || hash[3] >= 32 ||
        reinterpret_cast<uintptr_t>(hash) % alignof(ElfW(Addr)) ||
        bloom > (available - 16) / sizeof(ElfW(Addr)))
        return false;
    const size_t after_bloom = 16 + bloom * sizeof(ElfW(Addr));
    if (buckets > (available - after_bloom) / sizeof(uint32_t)) return false;
    const size_t after_buckets = after_bloom + buckets * sizeof(uint32_t);
    const auto* bytes = reinterpret_cast<const unsigned char*>(hash);
    gnu_bloom_filter_ = reinterpret_cast<ElfW(Addr)*>(const_cast<unsigned char*>(bytes + 16));
    gnu_bucket_ = reinterpret_cast<uint32_t*>(const_cast<unsigned char*>(bytes + after_bloom));
    gnu_chain_ = reinterpret_cast<uint32_t*>(const_cast<unsigned char*>(bytes + after_buckets));
    gnu_nbucket_ = buckets;
    gnu_symindx_ = start;
    gnu_bloom_size_ = bloom;
    gnu_shift2_ = hash[3];
    gnu_chain_count_ = (available - after_buckets) / sizeof(uint32_t);

    // Unlike System V hash, GNU hash has no nchain field. When the symbol table
    // size is unavailable, derive it from the largest symbol index reached by
    // walking the buckets and chains. The LSB of 1 marks the end of each chain;
    // the available bytes also bound the walk if the chain is malformed.
    size_t count = start;
    for (size_t i = 0; i < buckets; ++i) {
        const size_t first = gnu_bucket_[i];
        if (!first) continue;
        if (first < start || first - start >= gnu_chain_count_) return false;
        size_t index = first - start;
        do {
            if (index >= gnu_chain_count_) return false;
        } while (!(gnu_chain_[index++] & 1U));
        count = std::max(count, start + index);
    }
    if (!dynsym_count_) dynsym_count_ = count;
    return true;
}

bool ElfImage::initDynamic() {
    // Section headers are not required by the dynamic linker and may be absent.
    // PT_DYNAMIC describes the tables needed for dynamic symbol lookup without
    // relying on section names or section headers.
    const ElfW(Phdr)* dynamic = nullptr;
    for (size_t i = 0; i < header_->e_phnum; ++i)
        if (phdr_[i].p_type == PT_DYNAMIC) dynamic = &phdr_[i];
    if (!dynamic) return true;
    if (!inFile(dynamic->p_offset, dynamic->p_filesz) ||
        !fileOffset(dynamic->p_vaddr, dynamic->p_filesz) || dynamic->p_filesz % sizeof(ElfW(Dyn)))
        return false;
    ElfW(Addr) symtab = 0, strtab = 0, hash = 0, gnu_hash = 0;
    uint64_t strsz = 0, syment = 0;
    const auto* entries = pointer_at<ElfW(Dyn)>(map_base_, dynamic->p_offset);
    for (size_t i = 0; i < dynamic->p_filesz / sizeof(ElfW(Dyn)); ++i) {
        const auto& entry = entries[i];
        if (entry.d_tag == DT_NULL) break;
        switch (entry.d_tag) {
        case DT_SYMTAB:
            symtab = entry.d_un.d_ptr;
            break;
        case DT_STRTAB:
            strtab = entry.d_un.d_ptr;
            break;
        case DT_STRSZ:
            strsz = entry.d_un.d_val;
            break;
        case DT_SYMENT:
            syment = entry.d_un.d_val;
            break;
        case DT_HASH:
            hash = entry.d_un.d_ptr;
            break;
        case DT_GNU_HASH:
            gnu_hash = entry.d_un.d_ptr;
            break;
        default:
            break;
        }
    }
    // DT_SYMTAB, DT_STRTAB and the hash pointers contain ELF virtual addresses,
    // not file offsets. Translate them through their LOAD segments before reading.
    if (syment && syment != sizeof(ElfW(Sym))) return false;
    if (strtab && strsz) {
        const auto offset = fileOffset(strtab, strsz);
        if (!offset) return false;
        dynstr_ = pointer_at<char>(map_base_, *offset);
        dynstr_size_ = strsz;
    }
    // Derive available bytes from the backing PT_LOAD; do not read past the
    // segment when GNU hash buckets have no explicit chain length.
    auto load_bytes = [&](ElfW(Addr) address) {
        for (size_t i = 0; i < header_->e_phnum; ++i) {
            const auto& ph = phdr_[i];
            if (ph.p_type == PT_LOAD && address >= ph.p_vaddr && address - ph.p_vaddr < ph.p_filesz)
                return static_cast<size_t>(ph.p_filesz - (address - ph.p_vaddr));
        }
        return size_t{0};
    };
    if (hash && !nbucket_) {
        const auto offset = fileOffset(hash, 8);
        if (!offset || !initHash(pointer_at<uint32_t>(map_base_, *offset), load_bytes(hash), false))
            return false;
    }
    if (gnu_hash && !gnu_nbucket_) {
        const auto offset = fileOffset(gnu_hash, 16);
        if (!offset ||
            !initHash(pointer_at<uint32_t>(map_base_, *offset), load_bytes(gnu_hash), true))
            return false;
    }
    if (symtab && dynsym_count_) {
        if (dynsym_count_ > std::numeric_limits<size_t>::max() / sizeof(ElfW(Sym))) return false;
        const auto offset = fileOffset(symtab, dynsym_count_ * sizeof(ElfW(Sym)));
        if (!offset) return false;
        dynsym_ = pointer_at<ElfW(Sym)>(map_base_, *offset);
    }
    return true;
}

void ElfImage::mapFile() {
    int fd = open(library_path_.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    struct stat file_stat{};
    // A pathname may now refer to a different file from the one already mapped.
    // When its mapping identity is supplied, compare the device and inode before
    // interpreting the file's contents.
    if (fstat(fd, &file_stat) || file_stat.st_size < static_cast<off_t>(sizeof(ElfW(Ehdr))) ||
        (expected_inode_ &&
         (expected_dev_ != file_stat.st_dev || expected_inode_ != file_stat.st_ino))) {
        close(fd);
        return;
    }
    map_size_ = file_stat.st_size;

    map_base_ = mmap(nullptr, map_size_, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);

    if (map_base_ == MAP_FAILED) {
        map_base_ = nullptr;
        return;
    }

    header_ = static_cast<ElfW(Ehdr)*>(map_base_);
    // Validate the ELF format and program header table before following offsets
    // from the file. ElfW types describe the native ELF class of this build.
    if (memcmp(header_->e_ident, ELFMAG, SELFMAG) ||
        header_->e_ident[EI_CLASS] != (sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32) ||
        header_->e_ident[EI_DATA] != ELFDATA2LSB || header_->e_version != EV_CURRENT ||
        (header_->e_type != ET_DYN && header_->e_type != ET_EXEC) ||
        header_->e_phentsize != sizeof(ElfW(Phdr)) || !header_->e_phnum ||
        !inFile(header_->e_phoff, uint64_t(header_->e_phnum) * sizeof(ElfW(Phdr))))
        return;

    phdr_ = pointer_at<ElfW(Phdr)>(map_base_, header_->e_phoff);
    const ElfW(Phdr)* first_load = nullptr;
    // Validate every LOAD segment, but calculate the runtime load bias only once
    // using the segment with the lowest file offset.
    for (size_t i = 0; i < header_->e_phnum; ++i) {
        const auto& ph = phdr_[i];
        if (ph.p_type != PT_LOAD) continue;
        if (ph.p_filesz > ph.p_memsz || !inFile(ph.p_offset, ph.p_filesz) ||
            ph.p_memsz > std::numeric_limits<ElfW(Addr)>::max() - ph.p_vaddr ||
            (ph.p_align > 1 && ((ph.p_align & (ph.p_align - 1)) ||
                                ph.p_vaddr % ph.p_align != ph.p_offset % ph.p_align)))
            return;
        if (!first_load || ph.p_offset < first_load->p_offset) first_load = &ph;
    }
    if (!first_load) return;
    if (!base_is_load_bias_ && first_load->p_offset) return;
    // Calculate the "load bias". This is the difference between the runtime address
    // where a segment is loaded and its ELF virtual address.
    // A path/mapping-base pair uses the offset-zero mapping from /proc/pid/maps.
    // Subtract the first LOAD segment's virtual address relative to its file offset
    // to obtain the load bias. dl_iterate_phdr instead provides the load bias directly.
    // We only need to calculate this once; file offsets are translated separately
    // using the LOAD segment that contains the requested virtual address.
    const uintptr_t base = reinterpret_cast<uintptr_t>(base_address_);
    runtime_bias_ = base_is_load_bias_ ? base : base - (first_load->p_vaddr - first_load->p_offset);

    if (header_->e_shnum) {
        if (header_->e_shentsize != sizeof(ElfW(Shdr)) ||
            !inFile(header_->e_shoff, uint64_t(header_->e_shnum) * sizeof(ElfW(Shdr))))
            return;
        const auto* sections = pointer_at<ElfW(Shdr)>(map_base_, header_->e_shoff);

        // Iterate through section headers to find the ones we need for symbol lookup.
        for (size_t i = 0; i < header_->e_shnum; ++i) {
            const auto& sh = sections[i];
            if (sh.sh_type != SHT_NOBITS && !inFile(sh.sh_offset, sh.sh_size)) return;
            if (sh.sh_type == SHT_DYNSYM || sh.sh_type == SHT_SYMTAB) {
                if (sh.sh_entsize != sizeof(ElfW(Sym)) || sh.sh_size % sizeof(ElfW(Sym)) ||
                    sh.sh_link >= header_->e_shnum || sections[sh.sh_link].sh_type != SHT_STRTAB ||
                    !inFile(sections[sh.sh_link].sh_offset, sections[sh.sh_link].sh_size))
                    return;
                auto* symbols = pointer_at<ElfW(Sym)>(map_base_, sh.sh_offset);
                // There can be multiple string tables. Each symbol table identifies
                // its associated string table through sh_link, without relying on its name.
                const auto* strings = pointer_at<char>(map_base_, sections[sh.sh_link].sh_offset);
                if (sh.sh_type == SHT_DYNSYM) {
                    dynsym_ = symbols;
                    dynsym_count_ = sh.sh_size / sizeof(ElfW(Sym));
                    dynstr_ = strings;
                    dynstr_size_ = sections[sh.sh_link].sh_size;
                } else {
                    symtab_ = symbols;
                    symtab_count_ = sh.sh_size / sizeof(ElfW(Sym));
                    strtab_ = strings;
                    strtab_size_ = sections[sh.sh_link].sh_size;
                }
            }
            if (sh.sh_type == SHT_HASH || sh.sh_type == SHT_GNU_HASH) {
                if (sh.sh_offset % alignof(uint32_t) ||
                    !initHash(pointer_at<uint32_t>(map_base_, sh.sh_offset), sh.sh_size,
                              sh.sh_type == SHT_GNU_HASH))
                    return;
            }
        }
    } else if (header_->e_shoff) {
        return;  // Extended section numbering is not supported by this reader.
    }
    if (!initDynamic()) return;
    validated_ = true;
}

ElfImage::~ElfImage() {
    if (map_base_) {
        munmap(map_base_, map_size_);
    }
}

ElfW(Addr) ElfImage::findSymbolAddress(std::string_view symbol_name) const {
    // Find the symbol's entry in the ELF symbol table.
    const auto* symbol = findSymbol(symbol_name);

    // The final virtual address is:
    // runtime load bias + symbol value (st_value).
    // st_value is an ELF virtual address, not a file offset. The load bias adjusts
    // it to the address at which the image is loaded in the process.
    return symbol ? runtime_bias_ + symbol->st_value : 0;
}

size_t ElfImage::findFunctionSize(uintptr_t address) const {
    if (!isValid()) return 0;
    for (auto [table, count] :
         {std::pair{dynsym_, dynsym_count_}, std::pair{symtab_, symtab_count_}}) {
        for (ElfW(Off) i = 0; table && i < count; ++i) {
            const auto& symbol = table[i];
            if ((symbol.st_info & 0xf) == STT_FUNC && symbol.st_shndx != SHN_UNDEF &&
                symbol.st_size && runtime_bias_ + symbol.st_value == address)
                return symbol.st_size;
        }
    }
    return 0;
}

ElfW(Xword) ElfImage::findSymbolSize(std::string_view symbol_name) const {
    const auto* symbol = findSymbol(symbol_name);
    return symbol ? symbol->st_size : 0;
}

std::optional<ElfImage::Symbol> ElfImage::findFunctionSymbol(std::string_view symbol_name) const {
    const auto* symbol = findSymbol(symbol_name);
    if (!symbol || (symbol->st_info & 0xf) != STT_FUNC ||
        !fileOffset(symbol->st_value, symbol->st_size ? symbol->st_size : 1, true))
        return std::nullopt;
    return Symbol{runtime_bias_ + symbol->st_value, symbol->st_value, symbol->st_size};
}

std::optional<ElfImage::Symbol> ElfImage::findFunctionSymbol(std::string_view name,
                                                             SymbolTable table) const {
    if (!isValid()) return std::nullopt;
    const bool dynamic = table == SymbolTable::Dynamic;
    const auto* symbols = dynamic ? dynsym_ : symtab_;
    const auto count = dynamic ? dynsym_count_ : symtab_count_;
    for (ElfW(Off) i = 0; symbols && i < count; ++i) {
        const auto& symbol = symbols[i];
        if ((symbol.st_info & 0xf) != STT_FUNC || !symbol.st_size ||
            !matchesName(&symbol, name, dynamic))
            continue;
        if (dynamic && (ELF32_ST_BIND(symbol.st_info) != STB_GLOBAL &&
                        ELF32_ST_BIND(symbol.st_info) != STB_WEAK))
            continue;
        const unsigned char visibility = symbol.st_other & 3;
        if (dynamic && visibility != STV_DEFAULT && visibility != STV_PROTECTED) continue;
        if (!fileOffset(symbol.st_value, symbol.st_size, true)) continue;
        return Symbol{runtime_bias_ + symbol.st_value, symbol.st_value, symbol.st_size};
    }
    return std::nullopt;
}

bool ElfImage::containsExecutable(uintptr_t address, size_t size) const {
    return isValid() && address >= runtime_bias_ &&
           fileOffset(address - runtime_bias_, size, true).has_value();
}

bool ElfImage::readExecutable(uintptr_t address, void* out, size_t size) const {
    if (!isValid() || !out || address < runtime_bias_) return false;
    const auto offset = fileOffset(address - runtime_bias_, size, true);
    if (!offset) return false;
    memcpy(out, pointer_at<const unsigned char>(map_base_, *offset), size);
    return true;
}

std::vector<uintptr_t> ElfImage::scanExecutable(const unsigned char* pattern, size_t size) const {
    std::vector<uintptr_t> matches;
    if (!isValid() || !pattern || !size) return matches;
    for (size_t i = 0; i < header_->e_phnum; ++i) {
        const auto& ph = phdr_[i];
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || size > ph.p_filesz) continue;
        const auto* begin = pointer_at<const unsigned char>(map_base_, ph.p_offset);
        const auto* end = begin + ph.p_filesz;
        for (auto* pos = begin; pos <= end - size;) {
            pos = std::search(pos, end, pattern, pattern + size);
            if (pos == end) break;
            matches.push_back(runtime_bias_ + ph.p_vaddr + (pos - begin));
            if (matches.size() >= 256) return matches;  // Ambiguity fails closed.
            ++pos;
        }
    }
    return matches;
}

bool ElfImage::matchesName(const ElfW(Sym) * symbol, std::string_view name, bool dynamic) const {
    if (!symbol || symbol->st_shndx == SHN_UNDEF) return false;
    return dynamic ? (dynstr_ && named(dynstr_, dynstr_size_, symbol->st_name, name))
                   : (strtab_ && named(strtab_, strtab_size_, symbol->st_name, name));
}

const ElfW(Sym) * ElfImage::findSymbol(std::string_view name) const {
    if (!isValid()) return nullptr;
    // We try the lookup methods in order of efficiency:
    // 1. GNU Hash: Fastest, uses a Bloom filter.
    // 2. System V Hash: Slower, but still a hash table.
    // 3. Linear Scan: Slowest on the first lookup, searches the dynamic symbol table,
    //    then consults the on-demand cache of the regular symbol table.

    if (auto* result = findSymbolByGnuHash(name, calculateGnuHash(name))) return result;
    if (auto* result = findSymbolBySysvHash(name, calculateSysvHash(name))) return result;
    for (size_t i = 0; dynsym_ && i < dynsym_count_; ++i)
        if (matchesName(&dynsym_[i], name, true)) return &dynsym_[i];
    // The linear scan only modifies the mutable symbol cache, so it can remain const.
    return findSymbolByLinearScan(name);
}

/*
 * GNU Hash (.gnu.hash) Lookup Algorithm
 *
 * This is a highly efficient hash table for symbol lookups, designed to minimize cache misses.
 *
 * Structure Diagram:
 *
 * +-----------------+
 * | Header          | (nbucket, symindx, bloom_size, shift2)
 * +-----------------+
 * | Bloom Filter    | (bloom_size words)
 * +-----------------+
 * | Hash Buckets    | (nbucket integers)
 * +-----------------+
 * | Hash Chain      | (...)
 * +-----------------+
 *
 * Lookup Steps:
 * 1. Calculate the GNU hash of the symbol name.
 *
 * 2. Check the Bloom Filter:
 *    - The Bloom filter is a probabilistic data structure that can quickly tell us if a
 *      symbol is *definitely not* in the table.
 *    - Two hash values derived from the original hash are used to check bits in the filter.
 *    - If the check fails, the symbol is not in the GNU hash table, and we can stop early.
 *
 * 3. Locate the Hash Bucket:
 *    - If the Bloom filter passes, use `hash % nbucket` to find the starting symbol index
 *      in the `gnu_bucket_` array.
 *
 * 4. Traverse the Hash Chain:
 *    - Follow the chain starting from the index found in the bucket.
 *    - The chain entries are stored in `gnu_chain_`.
 *    - For each symbol in the chain whose stored hash matches, compare its full name
 *      with the target name.
 *    - The end of a chain is marked by the least significant bit (LSB) of the chain entry being 1.
 */
const ElfW(Sym) * ElfImage::findSymbolByGnuHash(std::string_view symbol_name,
                                                uint32_t gnu_hash) const {
    if (!gnu_bloom_filter_ || !gnu_nbucket_ || !gnu_bloom_size_ || !dynsym_) return nullptr;

    constexpr auto bloom_mask_bits = sizeof(ElfW(Addr)) * 8;
    const ElfW(Addr) bloom_word = gnu_bloom_filter_[(gnu_hash / bloom_mask_bits) % gnu_bloom_size_];
    const ElfW(Addr) mask = (1ULL << (gnu_hash % bloom_mask_bits)) |
                            (1ULL << ((gnu_hash >> gnu_shift2_) % bloom_mask_bits));

    // If the Bloom filter test fails, the symbol is definitely not present in this hash table.
    if ((bloom_word & mask) != mask) {
        return nullptr;
    }

    uint32_t sym_index = gnu_bucket_[gnu_hash % gnu_nbucket_];
    // This bucket is empty or points outside the range of hashed dynamic symbols.
    if (sym_index < gnu_symindx_ || sym_index >= dynsym_count_) return nullptr;

    // Traverse the chain for this hash bucket.
    for (size_t i = sym_index; i < dynsym_count_; ++i) {
        const size_t chain_index = i - gnu_symindx_;
        if (chain_index >= gnu_chain_count_) break;
        const uint32_t value = gnu_chain_[chain_index];
        // The top 31 bits of the chain entry are a hash validation.
        if (((value ^ gnu_hash) >> 1) == 0 && matchesName(&dynsym_[i], symbol_name, true))
            return &dynsym_[i];  // Found the symbol
        if (value & 1U) break;   // The LSB of 1 marks the end of the chain.
    }

    return nullptr;
}

const ElfW(Sym) * ElfImage::findSymbolBySysvHash(std::string_view symbol_name,
                                                 uint32_t sysv_hash) const {
    if (!nbucket_ || !dynsym_) return nullptr;

    // Use the hash to find the start of the chain in the bucket array.
    uint32_t index = bucket_[sysv_hash % nbucket_];
    for (size_t checked = 0; index && checked < chain_count_; ++checked) {
        if (index >= chain_count_ || index >= dynsym_count_) return nullptr;
        if (matchesName(&dynsym_[index], symbol_name, true))
            return &dynsym_[index];  // Found the symbol
        index = chain_[index];
    }
    return nullptr;
}

void ElfImage::buildSymbolCache() const {
    if (symbol_cache_.empty() && symtab_ != nullptr && strtab_ != nullptr) {
        symbol_cache_.reserve(symtab_count_);
        for (ElfW(Off) i = 0; i < symtab_count_; ++i) {
            const ElfW(Sym)* sym = &symtab_[i];
            const unsigned char type = sym->st_info & 0xf;
            // Cache only function and object symbols that have a size.
            if (sym->st_shndx == SHN_UNDEF || !sym->st_size ||
                (type != STT_FUNC && type != STT_OBJECT) || sym->st_name >= strtab_size_)
                continue;
            const char* str = strtab_ + sym->st_name;
            const char* end = static_cast<const char*>(memchr(str, 0, strtab_size_ - sym->st_name));
            if (end) symbol_cache_.emplace(std::string_view(str, end - str), sym);
        }
    }
}

const ElfW(Sym) * ElfImage::findSymbolByLinearScan(std::string_view symbol_name) const {
    buildSymbolCache();
    if (auto it = symbol_cache_.find(symbol_name); it != symbol_cache_.end()) {
        return it->second;
    }
    return nullptr;
}

std::string_view ElfImage::findSymbolNameByPrefix(std::string_view prefix) {
    if (!isValid()) return "";
    buildSymbolCache();
    for (const auto& pair : symbol_cache_) {
        std::string_view symbol_name = pair.first;
        if (symbol_name.size() >= prefix.size() && symbol_name.substr(0, prefix.size()) == prefix) {
            return symbol_name;
        }
    }
    return "";
}

bool ElfImage::findLoadedLibraryInfo(std::string_view library_name) {
    struct LibraryInfo {
        std::string_view name;
        std::string* path_out;
        void** base_addr_out;
        bool found;
    };

    LibraryInfo info = {library_name, &library_path_, &base_address_, false};

    dl_iterate_phdr(
        [](struct dl_phdr_info* phdr_info, size_t, void* data) -> int {
            auto* lib_info = static_cast<LibraryInfo*>(data);
            if (phdr_info->dlpi_name &&
                std::string_view(phdr_info->dlpi_name).find(lib_info->name) !=
                    std::string_view::npos) {
                *lib_info->path_out = phdr_info->dlpi_name;
                *lib_info->base_addr_out = reinterpret_cast<void*>(phdr_info->dlpi_addr);
                lib_info->found = true;
                return 1;  // Return non-zero to stop iteration
            }
            return 0;  // Continue iteration
        },
        &info);

    base_is_load_bias_ = true;
    return info.found;
}

}  // namespace ElfParser
