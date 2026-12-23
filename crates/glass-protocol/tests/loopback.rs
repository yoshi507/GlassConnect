//! Two in-process peers over loopback TCP: handshake, pairing, ping/pong,
//! clipboard, chunked file transfer with sha256, and a screen frame.
use glass_protocol::*;
use std::net::{TcpListener, TcpStream};

#[test]
fn loopback_pair_ping_clipboard_file_screen() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let phone = Identity::generate();
    let desktop = Identity::generate();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut s = handshake_responder(&mut stream, &desktop, "desktop-1", "Acer", "desktop").unwrap();
        // Pairing: request arrives, code must match what initiator derived.
        let req = s.recv_msg(&mut stream).unwrap();
        assert!(matches!(req, Message::PairRequest { .. }));
        s.send_msg(&mut stream, &Message::PairAccept {}).unwrap();
        // Ping -> pong
        assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Ping { msg: "hi".into() });
        s.send_msg(&mut stream, &Message::Pong {}).unwrap();
        // Clipboard
        assert_eq!(
            s.recv_msg(&mut stream).unwrap(),
            Message::Clipboard { text: "copied text".into() }
        );
        // File transfer
        let offer = s.recv_msg(&mut stream).unwrap();
        let (tid, size) = match offer {
            Message::FileOffer { transfer_id, size, .. } => (transfer_id, size),
            other => panic!("expected file_offer, got {other:?}"),
        };
        s.send_msg(&mut stream, &Message::FileAccept { transfer_id: tid.clone() }).unwrap();
        let mut re = Reassembler::new();
        let data = loop {
            match s.recv_msg(&mut stream).unwrap() {
                Message::FileChunk { seq, data_b64, .. } => { re.add(seq, &data_b64).unwrap(); }
                Message::FileDone { sha256, .. } => break re.finish(&sha256).unwrap(),
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(data.len() as u64, size);
        // Screen frame
        match s.recv_msg(&mut stream).unwrap() {
            Message::ScreenFrame { seq, width, height, jpeg_b64 } => {
                assert_eq!((seq, width, height), (1, 320, 240));
                assert_eq!(&unb64(&jpeg_b64).unwrap()[..2], &[0xFF, 0xD8]); // JPEG SOI
            }
            other => panic!("expected screen_frame, got {other:?}"),
        }
        (s.pairing_code.clone(), data)
    });

    let mut stream = TcpStream::connect(addr).unwrap();
    let mut s = handshake_initiator(&mut stream, &phone, "phone-1", "Galaxy", "phone", true).unwrap();
    s.send_msg(&mut stream, &Message::PairRequest { name: "Galaxy".into() }).unwrap();
    assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::PairAccept {});
    s.send_msg(&mut stream, &Message::Ping { msg: "hi".into() }).unwrap();
    assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Pong {});
    s.send_msg(&mut stream, &Message::Clipboard { text: "copied text".into() }).unwrap();

    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    s.send_msg(&mut stream, &Message::FileOffer {
        transfer_id: "t1".into(), name: "blob.bin".into(),
        size: data.len() as u64, mime: "application/octet-stream".into(),
    }).unwrap();
    assert!(matches!(s.recv_msg(&mut stream).unwrap(), Message::FileAccept { .. }));
    for chunk in chunk_file("t1", &data) {
        s.send_msg(&mut stream, &chunk).unwrap();
    }
    s.send_msg(&mut stream, &Message::FileDone {
        transfer_id: "t1".into(), sha256: sha256_hex(&data),
    }).unwrap();
    s.send_msg(&mut stream, &Message::ScreenFrame {
        seq: 1, width: 320, height: 240,
        jpeg_b64: b64(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10]),
    }).unwrap();

    let (server_code, received) = server.join().unwrap();
    assert_eq!(server_code, s.pairing_code, "pairing code must match on both sides");
    assert_eq!(received, data);
}

#[test]
fn unpaired_message_is_identifiable_for_rejection() {
    // The transport delivers it; the app layer must drop it via allowed_unpaired.
    assert!(!allowed_unpaired(&Message::RunCommand { name: "x".into() }));
    assert!(!allowed_unpaired(&Message::Lock {}));
    assert!(allowed_unpaired(&Message::PairReject {}));
}
