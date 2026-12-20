use core::mem::{align_of, offset_of, size_of};
use shlosilo::business::sign::WalletKiRecord;

/// Independent C-layout mirror for the frozen `WalletKiRecord` ABI.
#[repr(C)]
#[derive(Clone, Copy)]
struct WalletKiRecordMirror {
    transfer_idx: u32,
    wallet_fp: [u8; 8],
    key_image: [u8; 32],
    out_pub: [u8; 32],
    subaddress_major: u32,
    subaddress_minor: u32,
}

#[test]
fn wallet_ki_record_repr_c_layout_is_frozen() {
    let record = WalletKiRecord {
        transfer_idx: 0,
        wallet_fp: [0; 8],
        key_image: [0; 32],
        out_pub: [0; 32],
        subaddress_major: 0x12,
        subaddress_minor: 0x56,
    };
    assert_eq!(
        core::mem::size_of_val(&record.subaddress_major),
        core::mem::size_of::<u32>()
    );
    assert_eq!(
        core::mem::size_of_val(&record.subaddress_minor),
        core::mem::size_of::<u32>()
    );

    assert_eq!(size_of::<WalletKiRecord>(), 84);
    assert_eq!(size_of::<WalletKiRecordMirror>(), 84);
    assert_eq!(
        align_of::<WalletKiRecord>(),
        align_of::<WalletKiRecordMirror>()
    );
    assert_eq!(align_of::<WalletKiRecord>(), 4);

    assert_eq!(offset_of!(WalletKiRecord, transfer_idx), 0);
    assert_eq!(offset_of!(WalletKiRecord, wallet_fp), 4);
    assert_eq!(offset_of!(WalletKiRecord, key_image), 12);
    assert_eq!(offset_of!(WalletKiRecord, out_pub), 44);
    assert_eq!(offset_of!(WalletKiRecord, subaddress_major), 76);
    assert_eq!(offset_of!(WalletKiRecord, subaddress_minor), 80);

    assert_eq!(offset_of!(WalletKiRecordMirror, transfer_idx), 0);
    assert_eq!(offset_of!(WalletKiRecordMirror, wallet_fp), 4);
    assert_eq!(offset_of!(WalletKiRecordMirror, key_image), 12);
    assert_eq!(offset_of!(WalletKiRecordMirror, out_pub), 44);
    assert_eq!(offset_of!(WalletKiRecordMirror, subaddress_major), 76);
    assert_eq!(offset_of!(WalletKiRecordMirror, subaddress_minor), 80);
}
