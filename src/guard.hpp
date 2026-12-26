// SPDX-License-Identifier: BSD-3-Clause
// Guard rails around the process: no network, and where does the vault sit?
#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace npw {
// Refuses every socket family except local ones, for this process and all of
// its children. Call before any thread starts. False if the kernel said no.
bool forbid_network();
bool network_is_forbidden();                 // tries to make sockets
std::vector<std::string> online_interfaces();

enum class Medium : std::uint8_t {
    VeraCrypt, Luks, OtherCrypt,
    Memory,              // gone when the machine is switched off
    PlainDisk,
    FileSystem,          // neither of these: a network, a FUSE program... See Location::type
    UnknownDisk,
    NotFound,            // the path does not exist
};
enum class Place : std::uint8_t { Encrypted, Memory, Plain, Unknown };
struct Location {
    Medium medium = Medium::NotFound;
    std::string type;    // of the file system, as the kernel calls it
    Place place() const noexcept;                // what that means for a vault
};
Location locate(const std::string &path);
}
