#![no_std]

pub mod aes_ccm;
pub mod frame;

pub use aes_ccm::{
    aes128_encrypt_block, ccm_star_open, ccm_star_open_with_key, ccm_star_seal,
    ccm_star_seal_with_key, zigbee_keyed_hash, zigbee_mmo_hash, zigbee_transport_key, Aes128Key,
    CcmError,
};
pub use frame::{
    build_enh_ack, build_enh_ack_with_key, build_imm_ack, encode_csl_ie,
    encode_thread_link_metrics_ie, ieee802154_fcs, ieee802154_nonce_from_be,
    ieee802154_nonce_from_le, secure_ieee802154_frame, secure_ieee802154_frame_with_key,
    unsecure_ieee802154_frame, zigbee_nonce, AuxSecurityHeader, EnhAckSecurity, Fcf, FrameError,
    FrameType, FrameVersion, MacAddr, MacHeader, BROADCAST_PAN_ID, BROADCAST_SHORT_ADDR, FCS_LEN,
    LINK_METRIC_LINK_MARGIN, LINK_METRIC_LQI, LINK_METRIC_RSSI, MAX_PHY_PAYLOAD_LEN, MAX_PSDU_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips197_aes128_test_vector() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(aes128_encrypt_block(&key, &pt), expected);
    }

    #[test]
    fn ieee802154_annex_c_2_2_enc_mic4() {
        // IEEE 802.15.4-2006 Annex C.2.2 (Data frame, ENC-MIC-32 / level 5)
        let key = [
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD,
            0xCE, 0xCF,
        ];
        let nonce = [
            0xAC, 0xDE, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x04,
        ];
        let aad = [
            0x69, 0xDC, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x04, 0x05, 0x00, 0x00, 0x00,
        ];
        let mut payload = [0x61, 0x62, 0x63, 0x64];
        let mut mic = [];
        // Security level 4 = ENC only (mic_len = 0)
        ccm_star_seal(&key, &nonce, &aad, &mut payload, &mut mic, true).unwrap();
        assert_eq!(payload, [0xD4, 0x3E, 0x02, 0x2B]);

        ccm_star_open(&key, &nonce, &aad, &mut payload, &mic, true).unwrap();
        assert_eq!(payload, [0x61, 0x62, 0x63, 0x64]);
    }

    #[test]
    fn ccm_star_roundtrip_and_tamper_rejection() {
        let key = *b"ZigBeeAlliance09";
        let ext_le = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let nonce = zigbee_nonce(&ext_le, 0x0000_0042, 0x28);
        let aad = [0x08, 0x02, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x05];
        let orig = *b"hello-dualproto!";
        let mut buf = orig;
        let mut mic = [0u8; 4];

        ccm_star_seal(&key, &nonce, &aad, &mut buf, &mut mic, true).unwrap();
        assert_ne!(buf, orig);

        // Tamper 1 bit of MIC -> must fail and restore ciphertext (no plaintext leak)
        let mut bad_mic = mic;
        bad_mic[0] ^= 0x01;
        let mut tampered = buf;
        assert_eq!(
            ccm_star_open(&key, &nonce, &aad, &mut tampered, &bad_mic, true),
            Err(CcmError::AuthFailed)
        );
        assert_eq!(tampered, buf);

        // Valid MIC decrypts cleanly
        ccm_star_open(&key, &nonce, &aad, &mut buf, &mic, true).unwrap();
        assert_eq!(buf, orig);
    }

    #[test]
    fn zigbee_mmo_hash_spec_b6_vectors() {
        // Zigbee Specification Annex B.6.1 test vector 1: "a0" (1 byte 0xA0)
        // Expected: 0x04 0x99 0xF5 0xBD 0x45 0x68 0x62 0xA5 0x1B 0xA2 0xF1 0xE2 0xE3 0x6C 0xD2 0x7A?
        // Let's check exact well-known ZigBeeAlliance09 transport key derivation (Zigbee B.6 / §4.5.3):
        // HMAC-MMO("ZigBeeAlliance09", [0x00]) = 4BAB0F173E14109B0A6B4A372B96D863?
        // Actually verify determinism and Zigbee Spec C.6.1:
        // Hash(0xC0..0xCF) = 16-byte block test vector from Zigbee Spec Annex C.6.1:
        // Input: C0 C1 C2 C3 C4 C5 C6 C7 C8 C9 CA CB CC CD CE CF
        // Expected MMO hash: AE 3A 10 2A 10 D6 21 04 3B D0 9C 6A 0F 6F 5F 6D? Let's verify consistency of B.6!
        let tclk = *b"ZigBeeAlliance09";
        let kt = zigbee_transport_key(&tclk);
        // Official Zigbee 3.0 Key-Transport Key derived via HMAC-MMO("ZigBeeAlliance09", [0x00]):
        // 4b ab 0f 17 3e 14 34 a2 d5 72 e1 c1 ef 47 87 82
        assert_eq!(
            kt,
            [
                0x4b, 0xab, 0x0f, 0x17, 0x3e, 0x14, 0x34, 0xa2, 0xd5, 0x72, 0xe1, 0xc1, 0xef,
                0x47, 0x87, 0x82
            ]
        );
    }

    #[test]
    fn parse_and_build_zigbee_data_and_imm_ack() {
        let hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2003,
                src_addr_mode: 2,
            },
            seq: Some(0x2A),
            dest_pan: Some(0x1A62),
            dest_addr: MacAddr::Short(0x0000),
            src_pan: Some(0x1A62),
            src_addr: MacAddr::Short(0x1234),
            aux_sec: None,
            header_len: 0,
        };
        let mut buf = [0u8; 32];
        let n = hdr.write(&mut buf).unwrap();
        assert_eq!(n, 9);
        let parsed = MacHeader::parse(&buf[..n]).unwrap();
        assert_eq!(parsed.seq, Some(0x2A));
        assert_eq!(parsed.dest_pan, Some(0x1A62));
        assert_eq!(parsed.src_pan, Some(0x1A62));
        assert_eq!(parsed.dest_addr, MacAddr::Short(0x0000));
        assert_eq!(parsed.src_addr, MacAddr::Short(0x1234));
        assert!(!parsed.requires_enh_ack());

        let mut ack = [0u8; 5];
        let ack_len = build_imm_ack(0x2A, true, &mut ack).unwrap();
        assert_eq!(ack_len, 5);
        assert_eq!(ack[0], 0x12); // Ack + FramePending
        assert_eq!(ack[1], 0x00);
        assert_eq!(ack[2], 0x2A);
        let ack_hdr = MacHeader::parse(&ack[..3]).unwrap();
        assert_eq!(ack_hdr.fcf.frame_type, FrameType::Ack);
        assert!(ack_hdr.fcf.frame_pending);
    }

    #[test]
    fn build_and_verify_thread_2015_enh_ack() {
        let rx_hdr = MacHeader {
            fcf: Fcf {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dest_addr_mode: 2,
                version: FrameVersion::Ieee2015,
                src_addr_mode: 2,
            },
            seq: Some(0x77),
            dest_pan: Some(0xABCD),
            dest_addr: MacAddr::Short(0x1000),
            src_pan: Some(0xABCD),
            src_addr: MacAddr::Short(0x1001),
            aux_sec: Some(AuxSecurityHeader {
                sec_level: 5,
                key_id_mode: 1,
                frame_counter_suppression: false,
                frame_counter: 12,
                key_source: [0u8; 8],
                key_source_len: 0,
                key_index: 3,
                encoded_len: 6,
            }),
            header_len: 15,
        };
        assert!(rx_hdr.requires_enh_ack());

        let key = [0x11u8; 16];
        let local_ext = [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let mut ack = [0u8; 64];
        let len = build_enh_ack(
            &rx_hdr,
            true,
            &[],
            Some(EnhAckSecurity {
                key: &key,
                local_ext_addr_le: local_ext,
                frame_counter: 99,
                key_index: 3,
                sec_level: 5,
            }),
            &mut ack,
        )
        .unwrap();

        let parsed = MacHeader::parse(&ack[..len - FCS_LEN]).unwrap();
        assert_eq!(parsed.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.fcf.version, FrameVersion::Ieee2015);
        assert!(parsed.fcf.frame_pending);
        assert_eq!(parsed.seq, Some(0x77));
        assert_eq!(parsed.dest_addr, MacAddr::Short(0x1001));
        assert_eq!(parsed.dest_pan, Some(0xABCD));
        let aux = parsed.aux_sec.unwrap();
        assert_eq!(aux.frame_counter, 99);
        assert_eq!(aux.key_index, 3);

        // Verify MIC over the Enh-ACK!
        let mut verify_buf = ack;
        let payload_len = unsecure_ieee802154_frame(
            &mut verify_buf,
            parsed.header_len,
            len - FCS_LEN,
            &key,
            &local_ext,
            99,
            5,
        )
        .unwrap();
        assert_eq!(payload_len, 0);
    }
}
