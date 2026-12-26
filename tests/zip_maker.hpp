// SPDX-License-Identifier: BSD-3-Clause
// Builds zip files, correct ones and lying ones, for the tests and the fuzzer.
#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <zlib.h>

struct Entry {
    std::string name, content;
    bool deflate = true;
    // What the headers claim instead of the truth.
    std::uint32_t flags = 1u << 11, attributes = 0;
    int size_off = 0, packed_off = 0, crc_off = 0, local_size_off = 0;
    std::string local_name{}, extra{}, local_extra{};
    int offset = -1;                        // of the local header, as the directory gives it
    int method = -1;
};

inline void le(std::string &s, std::uint32_t v, int n) { for (; n > 0; --n, v >>= 8) s += static_cast<char>(v & 0xff); }

inline std::string deflated(std::string_view in) {
    std::string out(compressBound(static_cast<uLong>(in.size())) + 64, '\0');
    z_stream z{};
    deflateInit2(&z, 9, Z_DEFLATED, -MAX_WBITS, 9, Z_DEFAULT_STRATEGY);
    z.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(in.data()));   // NOLINT(cppcoreguidelines-pro-type-const-cast): zlib only reads it
    z.avail_in = static_cast<uInt>(in.size());
    z.next_out = reinterpret_cast<Bytef *>(out.data());
    z.avail_out = static_cast<uInt>(out.size());
    deflate(&z, Z_FINISH);
    out.resize(z.total_out);
    deflateEnd(&z);
    return out;
}

inline std::string make_zip(const std::vector<Entry> &entries, std::string_view comment = {}) {
    std::string zip, directory;
    for (const Entry &e : entries) {
        const std::string data = e.deflate ? deflated(e.content) : e.content;
        const auto crc = static_cast<std::uint32_t>(crc32(0, reinterpret_cast<const Bytef *>(e.content.data()), static_cast<uInt>(e.content.size())));
        const auto offset = e.offset >= 0 ? static_cast<std::uint32_t>(e.offset) : static_cast<std::uint32_t>(zip.size());
        const std::uint32_t method = e.method >= 0 ? static_cast<std::uint32_t>(e.method) : e.deflate ? 8u : 0u;
        const auto size = static_cast<std::uint32_t>(e.content.size()), packed = static_cast<std::uint32_t>(data.size());
        const std::string &local = e.local_name.empty() ? e.name : e.local_name;
        const auto common = [&](std::string &s, int size_off, const std::string &name, const std::string &extra) {
            le(s, 20, 2); le(s, e.flags, 2); le(s, method, 2); le(s, 0x5021, 4);
            le(s, crc + static_cast<std::uint32_t>(e.crc_off), 4);
            le(s, packed + static_cast<std::uint32_t>(e.packed_off), 4);
            le(s, size + static_cast<std::uint32_t>(size_off), 4);
            le(s, static_cast<std::uint32_t>(name.size()), 2); le(s, static_cast<std::uint32_t>(extra.size()), 2);
        };
        le(zip, 0x04034b50, 4);
        common(zip, e.size_off + e.local_size_off, local, e.local_extra);
        zip += local + e.local_extra + data;
        le(directory, 0x02014b50, 4); le(directory, 0x0314, 2);
        common(directory, e.size_off, e.name, e.extra);
        le(directory, 0, 2); le(directory, 0, 2); le(directory, 0, 2); le(directory, e.attributes, 4); le(directory, offset, 4);
        directory += e.name + e.extra;
    }
    const auto start = static_cast<std::uint32_t>(zip.size());
    zip += directory;
    le(zip, 0x06054b50, 4); le(zip, 0, 4);
    le(zip, static_cast<std::uint32_t>(entries.size()), 2); le(zip, static_cast<std::uint32_t>(entries.size()), 2);
    le(zip, static_cast<std::uint32_t>(directory.size()), 4); le(zip, start, 4);
    le(zip, static_cast<std::uint32_t>(comment.size()), 2);
    return zip.append(comment);
}
