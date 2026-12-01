/**
 * @file gadget_scrubber.cpp
 * @brief Post-link ELF64 x86_64 binary verifier and gadget neutralizer for
 *        Proteus, enforcing 0 XRSTOR (0F AE /5) and 100% LFENCE-paired,
 *        allowlisted WRPKRU (0F 01 EF) across all executable sections.
 */

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unordered_set>
#include <vector>

namespace proteus::scrubber {

struct ExecSection {
    uint32_t index = 0;
    std::string name;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t vaddr = 0;
};

struct SymbolEntry {
    std::string name;
    uint64_t vaddr = 0;
    uint64_t size = 0;
    uint16_t shndx = 0;
};

enum class GadgetKind {
    WrpkruUnfenced,
    WrpkruUnauthorized,
    WrpkruAuthorized,
    XrstorForbidden
};

struct GadgetFinding {
    GadgetKind kind = GadgetKind::WrpkruUnfenced;
    std::string section_name;
    std::string symbol_name;
    uint64_t file_offset = 0;
    uint64_t vaddr = 0;
    uint32_t byte_len = 0;
    bool aligned_hint = true;
};

struct ScanReport {
    uint64_t wrpkru_total = 0;
    uint64_t wrpkru_authorized = 0;
    uint64_t wrpkru_unfenced = 0;
    uint64_t wrpkru_unauthorized = 0;
    uint64_t xrstor_total = 0;
    std::vector<GadgetFinding> findings;
};

struct ElfImage {
    std::vector<uint8_t> bytes;
    Elf64_Ehdr ehdr{};
    std::vector<Elf64_Shdr> shdrs;
    std::vector<ExecSection> exec_sections;
    std::vector<SymbolEntry> symbols;
    std::unordered_set<uint64_t> authorized_wrpkru_vaddrs;
};

bool checkedRange(uint64_t offset, uint64_t size, uint64_t limit) {
    if (offset > limit) {
        return false;
    }
    return size <= (limit - offset);
}

bool checkedMul(uint64_t a, uint64_t b, uint64_t &out) {
    if (a != 0U && b > (std::numeric_limits<uint64_t>::max() / a)) {
        return false;
    }
    out = a * b;
    return true;
}

std::string readCStringBounded(const std::vector<uint8_t> &buf,
                               uint64_t tableOffset,
                               uint64_t tableSize,
                               uint32_t strOffset) {
    if (strOffset >= tableSize) {
        return "<invalid>";
    }
    const uint64_t start = tableOffset + strOffset;
    const uint64_t maxLen = tableSize - strOffset;
    const void *base = buf.data() + start;
    const void *nul = std::memchr(base, '\0', static_cast<size_t>(maxLen));
    if (nul == nullptr) {
        return "<unterminated>";
    }
    const size_t len = static_cast<const uint8_t *>(nul) -
                       static_cast<const uint8_t *>(base);
    return std::string(reinterpret_cast<const char *>(base), len);
}

bool readFileBytes(const std::string &path, std::vector<uint8_t> &out) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return false;
    }
    const std::ifstream::pos_type endPos = ifs.tellg();
    if (endPos <= 0) {
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(endPos);
    if (fileSize > (512ULL * 1024ULL * 1024ULL)) {
        return false;
    }
    out.resize(static_cast<size_t>(fileSize));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char *>(out.data()),
                  static_cast<std::streamsize>(fileSize))) {
        return false;
    }
    return true;
}

bool parseElf64(const std::string &path, ElfImage &img, std::string &err) {
    if (!readFileBytes(path, img.bytes)) {
        err = "failed to read ELF file: " + path;
        return false;
    }

    const uint64_t fileSize = img.bytes.size();
    if (fileSize < sizeof(Elf64_Ehdr)) {
        err = "file smaller than Elf64_Ehdr";
        return false;
    }

    std::memcpy(&img.ehdr, img.bytes.data(), sizeof(Elf64_Ehdr));
    if (std::memcmp(img.ehdr.e_ident, ELFMAG, SELFMAG) != 0) {
        err = "invalid ELF magic";
        return false;
    }
    if (img.ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        img.ehdr.e_ident[EI_DATA] != ELFDATA2LSB) {
        err = "unsupported ELF class or endianness (expected ELF64 LSB)";
        return false;
    }
    if (img.ehdr.e_machine != EM_X86_64) {
        err = "unsupported ELF machine (expected EM_X86_64)";
        return false;
    }
    if (img.ehdr.e_shentsize != sizeof(Elf64_Shdr) || img.ehdr.e_shnum == 0U) {
        err = "missing or invalid ELF section header table";
        return false;
    }

    uint64_t shTableBytes = 0;
    if (!checkedMul(img.ehdr.e_shnum, sizeof(Elf64_Shdr), shTableBytes) ||
        !checkedRange(img.ehdr.e_shoff, shTableBytes, fileSize)) {
        err = "section header table out of file bounds";
        return false;
    }

    img.shdrs.resize(img.ehdr.e_shnum);
    std::memcpy(img.shdrs.data(),
                img.bytes.data() + img.ehdr.e_shoff,
                static_cast<size_t>(shTableBytes));

    for (size_t i = 0; i < img.shdrs.size(); ++i) {
        const Elf64_Shdr &sh = img.shdrs[i];
        if (sh.sh_type != SHT_NOBITS &&
            !checkedRange(sh.sh_offset, sh.sh_size, fileSize)) {
            err = "section " + std::to_string(i) + " exceeds file bounds";
            return false;
        }
    }

    uint64_t shstrOff = 0;
    uint64_t shstrSize = 0;
    if (img.ehdr.e_shstrndx < img.ehdr.e_shnum &&
        img.ehdr.e_shstrndx != SHN_UNDEF) {
        const Elf64_Shdr &shstr = img.shdrs[img.ehdr.e_shstrndx];
        if (shstr.sh_type == SHT_STRTAB) {
            shstrOff = shstr.sh_offset;
            shstrSize = shstr.sh_size;
        }
    }

    for (uint32_t i = 0; i < static_cast<uint32_t>(img.shdrs.size()); ++i) {
        const Elf64_Shdr &sh = img.shdrs[i];
        if ((sh.sh_flags & SHF_EXECINSTR) == 0U || sh.sh_type == SHT_NOBITS) {
            continue;
        }
        ExecSection sec;
        sec.index = i;
        sec.name = (shstrSize > 0U)
                       ? readCStringBounded(img.bytes, shstrOff, shstrSize, sh.sh_name)
                       : ("sec_" + std::to_string(i));
        sec.offset = sh.sh_offset;
        sec.size = sh.sh_size;
        sec.vaddr = sh.sh_addr;
        img.exec_sections.push_back(sec);
    }

    // Parse SHT_SYMTAB (if present) for symbol attribution and allowlist matching.
    for (const Elf64_Shdr &sh : img.shdrs) {
        if (sh.sh_type != SHT_SYMTAB || sh.sh_entsize != sizeof(Elf64_Sym)) {
            continue;
        }
        if (sh.sh_link >= img.shdrs.size()) {
            continue;
        }
        const Elf64_Shdr &strSh = img.shdrs[sh.sh_link];
        if (strSh.sh_type != SHT_STRTAB) {
            continue;
        }
        const uint64_t count = sh.sh_size / sizeof(Elf64_Sym);
        for (uint64_t s = 0; s < count; ++s) {
            Elf64_Sym sym{};
            std::memcpy(&sym,
                        img.bytes.data() + sh.sh_offset + s * sizeof(Elf64_Sym),
                        sizeof(Elf64_Sym));
            if (sym.st_value == 0U || sym.st_size == 0U) {
                continue;
            }
            const unsigned char type = ELF64_ST_TYPE(sym.st_info);
            if (type != STT_FUNC && type != STT_NOTYPE) {
                continue;
            }
            SymbolEntry entry;
            entry.name = readCStringBounded(
                img.bytes, strSh.sh_offset, strSh.sh_size, sym.st_name);
            entry.vaddr = sym.st_value;
            entry.size = sym.st_size;
            entry.shndx = sym.st_shndx;
            img.symbols.push_back(entry);
        }
    }

    // Parse optional .proteus_authorized_wrpkru section (array of uint64_t vaddrs).
    for (const Elf64_Shdr &sh : img.shdrs) {
        if (shstrSize == 0U || sh.sh_type == SHT_NOBITS) {
            continue;
        }
        const std::string name = readCStringBounded(
            img.bytes, shstrOff, shstrSize, sh.sh_name);
        if (name == ".proteus_authorized_wrpkru" &&
            (sh.sh_size % sizeof(uint64_t)) == 0U) {
            const uint64_t count = sh.sh_size / sizeof(uint64_t);
            for (uint64_t k = 0; k < count; ++k) {
                uint64_t vaddr = 0;
                std::memcpy(&vaddr,
                            img.bytes.data() + sh.sh_offset + k * sizeof(uint64_t),
                            sizeof(uint64_t));
                img.authorized_wrpkru_vaddrs.insert(vaddr);
            }
        }
    }

    return true;
}

std::string findEnclosingSymbol(const ElfImage &img, uint64_t vaddr) {
    for (const SymbolEntry &sym : img.symbols) {
        if (vaddr >= sym.vaddr && (vaddr - sym.vaddr) < sym.size) {
            return sym.name;
        }
    }
    return "<unknown>";
}

bool isSymbolAllowlisted(const std::string &symName,
                       const std::vector<std::string> &allowPatterns) {
    for (const std::string &pat : allowPatterns) {
        if (!pat.empty() && symName.find(pat) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool isLfenceAt(const std::vector<uint8_t> &bytes, uint64_t offset, uint64_t end) {
    if (offset + 3U > end) {
        return false;
    }
    return bytes[offset] == 0x0FU &&
           bytes[offset + 1U] == 0xAEU &&
           bytes[offset + 2U] == 0xE8U;
}

bool isXrstorAt(const std::vector<uint8_t> &bytes, uint64_t offset, uint64_t end) {
    if (offset + 3U > end) {
        return false;
    }
    if (bytes[offset] != 0x0FU || bytes[offset + 1U] != 0xAEU) {
        return false;
    }
    const uint8_t modrm = bytes[offset + 2U];
    // 0F AE /5 with mod != 11b is XRSTOR mem; mod == 11b (0xE8..0xEF) is LFENCE.
    const uint8_t mod = (modrm >> 6U) & 0x3U;
    const uint8_t reg = (modrm >> 3U) & 0x7U;
    return mod != 3U && reg == 5U;
}

ScanReport scanExecutableSections(const ElfImage &img,
                                  const std::vector<std::string> &allowPatterns) {
    ScanReport report;

    for (const ExecSection &sec : img.exec_sections) {
        const uint64_t secEnd = sec.offset + sec.size;
        for (uint64_t off = sec.offset; off < secEnd; ++off) {
            const uint64_t rel = off - sec.offset;
            const uint64_t vaddr = sec.vaddr + rel;

            // Check 1-byte-offset WRPKRU (0F 01 EF).
            if (off + 3U <= secEnd &&
                img.bytes[off] == 0x0FU &&
                img.bytes[off + 1U] == 0x01U &&
                img.bytes[off + 2U] == 0xEFU) {
                ++report.wrpkru_total;
                const std::string symName = findEnclosingSymbol(img, vaddr);
                const bool hasLfence = isLfenceAt(img.bytes, off + 3U, secEnd);

                GadgetFinding f;
                f.section_name = sec.name;
                f.symbol_name = symName;
                f.file_offset = off;
                f.vaddr = vaddr;
                f.byte_len = 3U;

                if (!hasLfence) {
                    f.kind = GadgetKind::WrpkruUnfenced;
                    ++report.wrpkru_unfenced;
                } else {
                    const bool inSectionAllow =
                        img.authorized_wrpkru_vaddrs.count(vaddr) > 0U;
                    const bool inSymAllow =
                        isSymbolAllowlisted(symName, allowPatterns);

                    if (inSectionAllow || inSymAllow) {
                        f.kind = GadgetKind::WrpkruAuthorized;
                        ++report.wrpkru_authorized;
                    } else {
                        f.kind = GadgetKind::WrpkruUnauthorized;
                        ++report.wrpkru_unauthorized;
                    }
                }
                report.findings.push_back(f);
            }

            // Check 1-byte-offset XRSTOR (0F AE /5, mod != 11b).
            if (isXrstorAt(img.bytes, off, secEnd)) {
                ++report.xrstor_total;
                GadgetFinding f;
                f.kind = GadgetKind::XrstorForbidden;
                f.section_name = sec.name;
                f.symbol_name = findEnclosingSymbol(img, vaddr);
                f.file_offset = off;
                f.vaddr = vaddr;
                f.byte_len = 3U;
                report.findings.push_back(f);
            }
        }
    }

    return report;
}

const char *kindToString(GadgetKind k) {
    switch (k) {
    case GadgetKind::WrpkruUnfenced:
        return "WRPKRU_UNFENCED";
    case GadgetKind::WrpkruUnauthorized:
        return "WRPKRU_UNAUTHORIZED";
    case GadgetKind::WrpkruAuthorized:
        return "WRPKRU_AUTHORIZED";
    case GadgetKind::XrstorForbidden:
        return "XRSTOR_FORBIDDEN";
    }
    return "UNKNOWN";
}

bool hasViolations(const ScanReport &r) {
    return r.wrpkru_unfenced > 0U ||
           r.wrpkru_unauthorized > 0U ||
           r.xrstor_total > 0U;
}

uint64_t scrubViolations(ElfImage &img, const ScanReport &report) {
    uint64_t scrubbed = 0;
    for (const GadgetFinding &f : report.findings) {
        if (f.kind == GadgetKind::WrpkruAuthorized) {
            continue;
        }
        if (f.file_offset + f.byte_len <= img.bytes.size()) {
            for (uint32_t i = 0; i < f.byte_len; ++i) {
                img.bytes[f.file_offset + i] = 0xCCU; // INT3 trap
            }
            ++scrubbed;
        }
    }
    return scrubbed;
}

bool writeFileBytes(const std::string &path,
                    const std::vector<uint8_t> &bytes,
                    mode_t mode) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return false;
    }
    ofs.write(reinterpret_cast<const char *>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    if (!ofs.good()) {
        return false;
    }
    ofs.close();
    (void)::chmod(path.c_str(), mode);
    return true;
}

void printReport(const std::string &targetPath,
                 const ScanReport &r,
                 uint64_t scrubbedCount,
                 bool jsonMode) {
    if (jsonMode) {
        std::cout << "{"
                  << "\"target\":\"" << targetPath << "\","
                  << "\"wrpkru_total\":" << r.wrpkru_total << ","
                  << "\"wrpkru_authorized\":" << r.wrpkru_authorized << ","
                  << "\"wrpkru_unfenced\":" << r.wrpkru_unfenced << ","
                  << "\"wrpkru_unauthorized\":" << r.wrpkru_unauthorized << ","
                  << "\"xrstor_total\":" << r.xrstor_total << ","
                  << "\"scrubbed\":" << scrubbedCount << ","
                  << "\"pass\":" << (hasViolations(r) ? "false" : "true")
                  << "}\n";
        return;
    }

    std::cout << "[gadget_scrubber] Target: " << targetPath << "\n"
              << "  WRPKRU total=" << r.wrpkru_total
              << " authorized=" << r.wrpkru_authorized
              << " unfenced=" << r.wrpkru_unfenced
              << " unauthorized=" << r.wrpkru_unauthorized << "\n"
              << "  XRSTOR total=" << r.xrstor_total << "\n";

    for (const GadgetFinding &f : r.findings) {
        if (f.kind == GadgetKind::WrpkruAuthorized) {
            continue;
        }
        std::cerr << "  [VIOLATION] " << kindToString(f.kind)
                  << " sec=" << f.section_name
                  << " sym=" << f.symbol_name
                  << " off=0x" << std::hex << f.file_offset
                  << " vaddr=0x" << f.vaddr << std::dec << "\n";
    }
    if (scrubbedCount > 0U) {
        std::cout << "  Scrubbed " << scrubbedCount
                  << " gadget(s) with INT3 (0xCC)\n";
    }
}

void printUsage(const char *argv0) {
    std::cerr << "Usage: " << argv0
              << " [--verify | --scrub] [-o <out>] [--allow-symbol <pat>]"
              << " [--json] <elf64-binary>\n";
}

} // namespace proteus::scrubber

int main(int argc, char **argv) {
    using namespace proteus::scrubber;

    bool scrubMode = false;
    bool jsonMode = false;
    std::string inputPath;
    std::string outputPath;
    std::vector<std::string> allowPatterns;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--verify") {
            scrubMode = false;
        } else if (arg == "--scrub") {
            scrubMode = true;
        } else if (arg == "--json") {
            jsonMode = true;
        } else if (arg == "-o" && (i + 1) < argc) {
            outputPath = argv[++i];
        } else if (arg == "--allow-symbol" && (i + 1) < argc) {
            allowPatterns.emplace_back(argv[++i]);
        } else if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "[gadget_scrubber] Unknown option: " << arg << "\n";
            printUsage(argv[0]);
            return 2;
        } else {
            inputPath = arg;
        }
    }

    if (inputPath.empty()) {
        printUsage(argv[0]);
        return 2;
    }

    ElfImage img;
    std::string err;
    if (!parseElf64(inputPath, img, err)) {
        std::cerr << "[gadget_scrubber] ERROR: " << err << "\n";
        return 1;
    }

    const ScanReport report = scanExecutableSections(img, allowPatterns);

    if (scrubMode) {
        const uint64_t scrubbed = scrubViolations(img, report);
        const std::string dest = outputPath.empty() ? inputPath : outputPath;
        struct stat st {};
        mode_t mode = 0755;
        if (::stat(inputPath.c_str(), &st) == 0) {
            mode = st.st_mode & 07777;
        }
        if (!writeFileBytes(dest, img.bytes, mode)) {
            std::cerr << "[gadget_scrubber] ERROR: failed to write " << dest << "\n";
            return 1;
        }
        printReport(dest, report, scrubbed, jsonMode);
        return 0;
    }

    printReport(inputPath, report, 0U, jsonMode);
    return hasViolations(report) ? 1 : 0;
}
