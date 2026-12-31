//! Bluetooth HCI / ATT overview handler.
//!
//! Port of ``fnet/features/flows.py::bluetooth``.

use crate::common;
use fnet_core::context::FeatureContext;

pub fn bluetooth(ctx: &mut FeatureContext) {
    let fields: Vec<String> = [
        "frame.number",
        "bthci_cmd.opcode",
        "bthci_cmd.ogf",
        "bthci_evt.code",
        "bthci_acl.chandle",
        "btatt.opcode",
        "btatt.value",
    ]
    .iter()
    .map(|field| field.to_string())
    .collect();
    let rows = common::tshark_rows(
        ctx,
        &fields,
        "bthci_cmd or bthci_acl or bthci_evt",
        100_000,
        None,
    );
    common::table(ctx, "Bluetooth HCI", &fields, &rows, 300, 160);
    let payload_fields: Vec<String> = ["bthci_acl.data", "btatt.value"]
        .iter()
        .map(|field| field.to_string())
        .collect();
    common::payload_lines(
        ctx,
        "Bluetooth 数据",
        "bthci_acl or btatt",
        &payload_fields,
        300,
        0.55,
    );
}
