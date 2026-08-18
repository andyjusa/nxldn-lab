# Rust integration boundary

No in-house Rust rewrite is maintained or published by this project. A Rust
binary may be added only by integrating a public implementation whose license
permits redistribution and whose code covers the required raw-radio host path.

## Public candidates checked

- `spacemeowx2/slp-server-rust` is a Rust LAN-play relay server. It transports
  LAN packets between clients but does not create an `nl80211` LDN AP for an
  unmodified retail Switch.
- `spacemeowx2/ldn_mitm_rs` is an unfinished Switch-side MITM prototype. Its
  public tree does not implement the Linux `nl80211`/TAP host used here, and no
  repository license was present when checked.

Neither candidate is substituted for the working public Python radio host. If
another public Rust repository is selected, record its URL, immutable revision,
license, supported target, and upstream modifications before adding any binary
or source.

## Acceptance gates

A public Rust integration must, without locally reimplementing the protocol:

1. build for the GL-AR300M's MIPS/OpenWrt target;
2. create and clean up its AP, monitor, TAP, station, and key state;
3. emit ActionFrames accepted by `tomodachi-link inspect`;
4. associate with an unmodified retail Switch;
5. complete the Tomodachi CLTP transfer; and
6. restore the router's normal Wi-Fi after success, error, or interruption.

Until all gates pass, the tested implementation remains public
`sbjessee/LDN-TL-LTD` revision
`06c92bdae510b995f8256049388c2109c9dfb5a8` plus the compatibility-only patches
under `patches/`.
