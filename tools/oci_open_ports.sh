#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# B14: open Sovereign Fortress's ports in an Oracle Cloud security list (see oci_open_ports.py).
#   tools/oci_open_ports.sh --instance <ocid> [--public-dns] [--public-doh] [--apply]
exec python3 "$(dirname "${BASH_SOURCE[0]}")/oci_open_ports.py" "$@"
