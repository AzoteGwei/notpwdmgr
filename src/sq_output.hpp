// SPDX-License-Identifier: BSD-3-Clause
// English output of the bundled sq. These functions take views into the
// child's pipe buffers and keep only public metadata.
#pragma once
#include "pgp.hpp"

#include <map>

namespace npw::sq {

struct Inspection {
    std::map<std::string, PgpKey> keys;
    std::vector<PgpUserId> user_ids;
};

Inspection parse_inspect(std::string_view text);
// Order, packet version and secret material come from "sq packet dump".
PgpIdentity read_packets(Inspection, std::string_view dump);
std::vector<PgpSignature> parse_verdicts(std::string_view text);

} // namespace npw::sq
