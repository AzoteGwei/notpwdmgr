// SPDX-License-Identifier: BSD-3-Clause
// Guard rails around the process: no network, and where does the vault sit?
#pragma once
#include <string>
#include <vector>
namespace npw {
// Refuses every socket family except local ones, for this process and all of
// its children. Call before any thread starts. False if the kernel said no.
bool forbid_network();
bool network_is_forbidden();                 // tries to make sockets
std::vector<std::string> online_interfaces();

enum class Place { Encrypted, Memory, Plain, Unknown };
struct Location { Place place = Place::Unknown; std::string text; };
Location locate(const std::string &path);
}
