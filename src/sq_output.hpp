// SPDX-License-Identifier: BSD-3-Clause
// English output of the bundled sq. These functions take views into the
// child's pipe buffers and keep only public metadata.
#pragma once
#include "pgp.hpp"

#include <map>
#include <set>

namespace npw::sq {

struct Inspection {
    std::map<std::string, PgpKey> keys;
    std::vector<PgpUserId> user_ids;
};

Inspection parse_inspect(std::string_view text);
// Order, packet version and secret material come from "sq packet dump".
PgpIdentity read_packets(Inspection, std::string_view dump);
std::vector<PgpSignature> parse_verdicts(std::string_view text);

void check_recipients(std::string_view, std::set<std::string, std::less<>> wanted);
std::string decrypted_by(std::string_view);
std::optional<PgpTime> parse_time(std::string_view);
PgpProblem problem_of(std::string_view err);
std::string detail_of(const Secret &err);

} // namespace npw::sq
