#!/usr/bin/env python3
"""Roll out new IPA images to all baremetal nodes in available/manageable/maintenance state.

Usage: NEW_BOOTLOADER=<url> python3 rollout-ipa.py
       NEW_KERNEL=<uuid> NEW_RAMDISK=<uuid> NEW_BOOTLOADER=<url> python3 rollout-ipa.py
Optional: DRY_RUN=true, LIMIT=N

If NEW_KERNEL and NEW_RAMDISK are omitted, the script queries Glance for the newest
ipa-ubuntu-noble image pair. It first looks for images carrying a buildnumber property
(set by the CI build); if none are tagged it falls back to parsing the build number
from the image name (e.g. ipa-ubuntu-noble-kernel-44).
"""

import json
import logging
import os
import re
import subprocess
import sys

logging.basicConfig(level=logging.INFO, format="%(message)s")
LOG = logging.getLogger(__name__)

SAFE_STATES = {"available", "manageable"}

# builds from any other branch are dev/test, so only roll out ones from this branch
PRODUCTIVE_BRANCH = os.environ.get("PRODUCTIVE_BRANCH", "stable/2025.2")


def find_latest_ipa_images():
    """Find the newest ipa-ubuntu-noble kernel+ramdisk pair in Glance.

    Only looks at builds from the productive branch, so dev/test builds from other
    branches are skipped. Among those, picks the highest build number. Newer images
    carry the build number as a property; older ones don't, so for those we read it
    off the end of the image name.
    Returns (kernel_id, ramdisk_id, buildnumber), or (None, None, None) if no pair is found.
    """
    result = subprocess.run(
        ["openstack", "image", "list", "-f", "json"],
        capture_output=True, text=True, check=True,
    )
    candidates = [img for img in json.loads(result.stdout)
                  if "ipa-ubuntu-noble" in (img.get("Name") or "")]

    kernels = {}   # buildnumber -> id
    ramdisks = {}  # buildnumber -> id

    for img in candidates:
        image_id = img["ID"]
        name = img.get("Name") or ""
        detail = subprocess.run(
            ["openstack", "image", "show", image_id, "-f", "json"],
            capture_output=True, text=True, check=True,
        )
        info = json.loads(detail.stdout)
        fmt = info.get("disk_format", "")
        if fmt not in ("aki", "ari"):
            continue

        props = info.get("properties") or {}
        # skip dev/test builds from other branches; older images have no branch tag, so let those through
        branch = props.get("git_branch")
        if branch and branch != PRODUCTIVE_BRANCH:
            continue
        bn = props.get("buildnumber")
        if not bn:
            m = re.search(r"-(\d+)$", name)
            if m:
                bn = m.group(1)
        if not bn or not str(bn).isdigit():
            continue
        bn = str(bn)

        # aki = kernel image, ari = ramdisk image (Glance disk formats)
        if fmt == "aki":
            kernels[bn] = image_id
        else:  # ari
            ramdisks[bn] = image_id

    common = sorted(set(kernels) & set(ramdisks), key=int)
    if not common:
        return None, None, None
    latest = common[-1]
    return kernels[latest], ramdisks[latest], latest


if not os.environ.get("NEW_BOOTLOADER"):
    LOG.error("NEW_BOOTLOADER is required")
    sys.exit(1)

if os.environ.get("NEW_KERNEL") and os.environ.get("NEW_RAMDISK"):
    new_kernel = os.environ["NEW_KERNEL"]
    new_ramdisk = os.environ["NEW_RAMDISK"]
else:
    LOG.info("NEW_KERNEL/NEW_RAMDISK not set — querying Glance for newest ipa-ubuntu-noble build...")
    new_kernel, new_ramdisk, buildnumber = find_latest_ipa_images()
    if not new_kernel or not new_ramdisk:
        LOG.error("No ipa-ubuntu-noble image pair found in Glance. "
                  "Set NEW_KERNEL and NEW_RAMDISK explicitly, or run a build first.")
        sys.exit(1)
    LOG.info("Using build %s", buildnumber)

new_bootloader = os.environ["NEW_BOOTLOADER"]
dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
limit = int(os.environ.get("LIMIT", "0"))

LOG.info("kernel:     %s", new_kernel)
LOG.info("ramdisk:    %s", new_ramdisk)
LOG.info("bootloader: %s", new_bootloader)
if dry_run:
    LOG.info("(dry run)")

result = subprocess.run(
    ["openstack", "baremetal", "node", "list",
     "--fields", "uuid", "name", "provision_state", "maintenance", "driver_info",
     "-f", "json"],
    capture_output=True, text=True, check=True,
)
nodes = json.loads(result.stdout)

eligible, busy = [], []
for n in nodes:
    name = n.get("Name") or n.get("UUID", "")
    state = n.get("Provisioning State") or n.get("provision_state", "")
    maint = n.get("Maintenance") or n.get("maintenance", False)
    di = n.get("Driver Info") or n.get("driver_info") or {}
    if state not in SAFE_STATES and not maint:
        busy.append((name, state))
    elif di.get("deploy_kernel") != new_kernel or di.get("deploy_ramdisk") != new_ramdisk:
        eligible.append(name)

LOG.info("Eligible: %d  Busy: %d", len(eligible), len(busy))
for name, state in busy:
    LOG.info("  skipped: %s=%s", name, state)

if not eligible:
    LOG.info("Nothing to do.")
    sys.exit(0)

to_update = eligible[:limit] if limit > 0 else eligible

updated, failed = 0, 0
for node in to_update:
    if dry_run:
        LOG.info("  %s ... would update", node)
        continue
    r = subprocess.run(
        ["openstack", "baremetal", "node", "set",
         "--driver-info", f"deploy_kernel={new_kernel}",
         "--driver-info", f"deploy_ramdisk={new_ramdisk}",
         "--driver-info", f"bootloader={new_bootloader}",
         node],
        capture_output=True, text=True, check=False,
    )
    if r.returncode == 0:
        LOG.info("  %s ... ok", node)
        updated += 1
    else:
        LOG.error("  %s ... FAILED: %s", node, r.stderr.strip())
        failed += 1

if dry_run:
    LOG.info("Done (dry run).")
else:
    LOG.info("Updated: %d  Failed: %d", updated, failed)
    if busy:
        LOG.info("%d node(s) were busy and skipped, re-run to retry.", len(busy))
