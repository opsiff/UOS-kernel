// SPDX-License-Identifier: GPL-2.0

//! Camellia generic cipher module crate for RFC-006. Registers the
//! "camellia" cipher (driver "camellia-generic", priority 100), mirroring
//! crypto/camellia_generic.c (camellia_set_key at :960-984,
//! camellia_encrypt at :986-1010, camellia_decrypt at :1012-1036,
//! camellia_alg at :1038-1055, crypto_register_alg at :1059,
//! MODULE_ALIAS_CRYPTO at :1072-1073), the RUST=n fallback. camellia_ctx
//! is file-local in the C source (no shared header) and the file carries no
//! EXPORT_SYMBOL lines, so this crate reimplements the four S-box tables,
//! the key schedule and the round loops inline (strategy B, tea/seed
//! precedent) and crypto/Makefile gates camellia_generic.o out entirely in
//! the Rust state. The x86 asm siblings (camellia_glue.c,
//! camellia_aesni_avx_glue.c, camellia_aesni_avx2_glue.c) are self-contained
//! and never link against camellia_generic.c.

use kernel::{bindings, prelude::*};

module! {
    type: CamelliaCipher,
    name: "camellia_generic_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for the Camellia cipher (Rust)",
    license: "GPL",
    alias: [
        "camellia",
        "crypto-camellia",
        "camellia-generic",
        "crypto-camellia-generic",
    ],
}

// CAMELLIA_MIN_KEY_SIZE, CAMELLIA_MAX_KEY_SIZE, CAMELLIA_BLOCK_SIZE and
// CAMELLIA_TABLE_BYTE_LEN (crypto/camellia_generic.c:289-292).
const MIN_KEY_SIZE: c_uint = 16;
const MAX_KEY_SIZE: c_uint = 32;
const BLOCK_SIZE: c_uint = 16;
const TABLE_BYTE_LEN: usize = 272;

// camellia_sp1110 (crypto/camellia_generic.c:20-85).
const SP1110: [u32; 256] = [
    0x70707000u32,
    0x82828200u32,
    0x2c2c2c00u32,
    0xececec00u32,
    0xb3b3b300u32,
    0x27272700u32,
    0xc0c0c000u32,
    0xe5e5e500u32,
    0xe4e4e400u32,
    0x85858500u32,
    0x57575700u32,
    0x35353500u32,
    0xeaeaea00u32,
    0x0c0c0c00u32,
    0xaeaeae00u32,
    0x41414100u32,
    0x23232300u32,
    0xefefef00u32,
    0x6b6b6b00u32,
    0x93939300u32,
    0x45454500u32,
    0x19191900u32,
    0xa5a5a500u32,
    0x21212100u32,
    0xededed00u32,
    0x0e0e0e00u32,
    0x4f4f4f00u32,
    0x4e4e4e00u32,
    0x1d1d1d00u32,
    0x65656500u32,
    0x92929200u32,
    0xbdbdbd00u32,
    0x86868600u32,
    0xb8b8b800u32,
    0xafafaf00u32,
    0x8f8f8f00u32,
    0x7c7c7c00u32,
    0xebebeb00u32,
    0x1f1f1f00u32,
    0xcecece00u32,
    0x3e3e3e00u32,
    0x30303000u32,
    0xdcdcdc00u32,
    0x5f5f5f00u32,
    0x5e5e5e00u32,
    0xc5c5c500u32,
    0x0b0b0b00u32,
    0x1a1a1a00u32,
    0xa6a6a600u32,
    0xe1e1e100u32,
    0x39393900u32,
    0xcacaca00u32,
    0xd5d5d500u32,
    0x47474700u32,
    0x5d5d5d00u32,
    0x3d3d3d00u32,
    0xd9d9d900u32,
    0x01010100u32,
    0x5a5a5a00u32,
    0xd6d6d600u32,
    0x51515100u32,
    0x56565600u32,
    0x6c6c6c00u32,
    0x4d4d4d00u32,
    0x8b8b8b00u32,
    0x0d0d0d00u32,
    0x9a9a9a00u32,
    0x66666600u32,
    0xfbfbfb00u32,
    0xcccccc00u32,
    0xb0b0b000u32,
    0x2d2d2d00u32,
    0x74747400u32,
    0x12121200u32,
    0x2b2b2b00u32,
    0x20202000u32,
    0xf0f0f000u32,
    0xb1b1b100u32,
    0x84848400u32,
    0x99999900u32,
    0xdfdfdf00u32,
    0x4c4c4c00u32,
    0xcbcbcb00u32,
    0xc2c2c200u32,
    0x34343400u32,
    0x7e7e7e00u32,
    0x76767600u32,
    0x05050500u32,
    0x6d6d6d00u32,
    0xb7b7b700u32,
    0xa9a9a900u32,
    0x31313100u32,
    0xd1d1d100u32,
    0x17171700u32,
    0x04040400u32,
    0xd7d7d700u32,
    0x14141400u32,
    0x58585800u32,
    0x3a3a3a00u32,
    0x61616100u32,
    0xdedede00u32,
    0x1b1b1b00u32,
    0x11111100u32,
    0x1c1c1c00u32,
    0x32323200u32,
    0x0f0f0f00u32,
    0x9c9c9c00u32,
    0x16161600u32,
    0x53535300u32,
    0x18181800u32,
    0xf2f2f200u32,
    0x22222200u32,
    0xfefefe00u32,
    0x44444400u32,
    0xcfcfcf00u32,
    0xb2b2b200u32,
    0xc3c3c300u32,
    0xb5b5b500u32,
    0x7a7a7a00u32,
    0x91919100u32,
    0x24242400u32,
    0x08080800u32,
    0xe8e8e800u32,
    0xa8a8a800u32,
    0x60606000u32,
    0xfcfcfc00u32,
    0x69696900u32,
    0x50505000u32,
    0xaaaaaa00u32,
    0xd0d0d000u32,
    0xa0a0a000u32,
    0x7d7d7d00u32,
    0xa1a1a100u32,
    0x89898900u32,
    0x62626200u32,
    0x97979700u32,
    0x54545400u32,
    0x5b5b5b00u32,
    0x1e1e1e00u32,
    0x95959500u32,
    0xe0e0e000u32,
    0xffffff00u32,
    0x64646400u32,
    0xd2d2d200u32,
    0x10101000u32,
    0xc4c4c400u32,
    0x00000000u32,
    0x48484800u32,
    0xa3a3a300u32,
    0xf7f7f700u32,
    0x75757500u32,
    0xdbdbdb00u32,
    0x8a8a8a00u32,
    0x03030300u32,
    0xe6e6e600u32,
    0xdadada00u32,
    0x09090900u32,
    0x3f3f3f00u32,
    0xdddddd00u32,
    0x94949400u32,
    0x87878700u32,
    0x5c5c5c00u32,
    0x83838300u32,
    0x02020200u32,
    0xcdcdcd00u32,
    0x4a4a4a00u32,
    0x90909000u32,
    0x33333300u32,
    0x73737300u32,
    0x67676700u32,
    0xf6f6f600u32,
    0xf3f3f300u32,
    0x9d9d9d00u32,
    0x7f7f7f00u32,
    0xbfbfbf00u32,
    0xe2e2e200u32,
    0x52525200u32,
    0x9b9b9b00u32,
    0xd8d8d800u32,
    0x26262600u32,
    0xc8c8c800u32,
    0x37373700u32,
    0xc6c6c600u32,
    0x3b3b3b00u32,
    0x81818100u32,
    0x96969600u32,
    0x6f6f6f00u32,
    0x4b4b4b00u32,
    0x13131300u32,
    0xbebebe00u32,
    0x63636300u32,
    0x2e2e2e00u32,
    0xe9e9e900u32,
    0x79797900u32,
    0xa7a7a700u32,
    0x8c8c8c00u32,
    0x9f9f9f00u32,
    0x6e6e6e00u32,
    0xbcbcbc00u32,
    0x8e8e8e00u32,
    0x29292900u32,
    0xf5f5f500u32,
    0xf9f9f900u32,
    0xb6b6b600u32,
    0x2f2f2f00u32,
    0xfdfdfd00u32,
    0xb4b4b400u32,
    0x59595900u32,
    0x78787800u32,
    0x98989800u32,
    0x06060600u32,
    0x6a6a6a00u32,
    0xe7e7e700u32,
    0x46464600u32,
    0x71717100u32,
    0xbababa00u32,
    0xd4d4d400u32,
    0x25252500u32,
    0xababab00u32,
    0x42424200u32,
    0x88888800u32,
    0xa2a2a200u32,
    0x8d8d8d00u32,
    0xfafafa00u32,
    0x72727200u32,
    0x07070700u32,
    0xb9b9b900u32,
    0x55555500u32,
    0xf8f8f800u32,
    0xeeeeee00u32,
    0xacacac00u32,
    0x0a0a0a00u32,
    0x36363600u32,
    0x49494900u32,
    0x2a2a2a00u32,
    0x68686800u32,
    0x3c3c3c00u32,
    0x38383800u32,
    0xf1f1f100u32,
    0xa4a4a400u32,
    0x40404000u32,
    0x28282800u32,
    0xd3d3d300u32,
    0x7b7b7b00u32,
    0xbbbbbb00u32,
    0xc9c9c900u32,
    0x43434300u32,
    0xc1c1c100u32,
    0x15151500u32,
    0xe3e3e300u32,
    0xadadad00u32,
    0xf4f4f400u32,
    0x77777700u32,
    0xc7c7c700u32,
    0x80808000u32,
    0x9e9e9e00u32,
];

// camellia_sp0222 (crypto/camellia_generic.c:87-152).
const SP0222: [u32; 256] = [
    0x00e0e0e0u32,
    0x00050505u32,
    0x00585858u32,
    0x00d9d9d9u32,
    0x00676767u32,
    0x004e4e4eu32,
    0x00818181u32,
    0x00cbcbcbu32,
    0x00c9c9c9u32,
    0x000b0b0bu32,
    0x00aeaeaeu32,
    0x006a6a6au32,
    0x00d5d5d5u32,
    0x00181818u32,
    0x005d5d5du32,
    0x00828282u32,
    0x00464646u32,
    0x00dfdfdfu32,
    0x00d6d6d6u32,
    0x00272727u32,
    0x008a8a8au32,
    0x00323232u32,
    0x004b4b4bu32,
    0x00424242u32,
    0x00dbdbdbu32,
    0x001c1c1cu32,
    0x009e9e9eu32,
    0x009c9c9cu32,
    0x003a3a3au32,
    0x00cacacau32,
    0x00252525u32,
    0x007b7b7bu32,
    0x000d0d0du32,
    0x00717171u32,
    0x005f5f5fu32,
    0x001f1f1fu32,
    0x00f8f8f8u32,
    0x00d7d7d7u32,
    0x003e3e3eu32,
    0x009d9d9du32,
    0x007c7c7cu32,
    0x00606060u32,
    0x00b9b9b9u32,
    0x00bebebeu32,
    0x00bcbcbcu32,
    0x008b8b8bu32,
    0x00161616u32,
    0x00343434u32,
    0x004d4d4du32,
    0x00c3c3c3u32,
    0x00727272u32,
    0x00959595u32,
    0x00abababu32,
    0x008e8e8eu32,
    0x00bababau32,
    0x007a7a7au32,
    0x00b3b3b3u32,
    0x00020202u32,
    0x00b4b4b4u32,
    0x00adadadu32,
    0x00a2a2a2u32,
    0x00acacacu32,
    0x00d8d8d8u32,
    0x009a9a9au32,
    0x00171717u32,
    0x001a1a1au32,
    0x00353535u32,
    0x00ccccccu32,
    0x00f7f7f7u32,
    0x00999999u32,
    0x00616161u32,
    0x005a5a5au32,
    0x00e8e8e8u32,
    0x00242424u32,
    0x00565656u32,
    0x00404040u32,
    0x00e1e1e1u32,
    0x00636363u32,
    0x00090909u32,
    0x00333333u32,
    0x00bfbfbfu32,
    0x00989898u32,
    0x00979797u32,
    0x00858585u32,
    0x00686868u32,
    0x00fcfcfcu32,
    0x00ecececu32,
    0x000a0a0au32,
    0x00dadadau32,
    0x006f6f6fu32,
    0x00535353u32,
    0x00626262u32,
    0x00a3a3a3u32,
    0x002e2e2eu32,
    0x00080808u32,
    0x00afafafu32,
    0x00282828u32,
    0x00b0b0b0u32,
    0x00747474u32,
    0x00c2c2c2u32,
    0x00bdbdbdu32,
    0x00363636u32,
    0x00222222u32,
    0x00383838u32,
    0x00646464u32,
    0x001e1e1eu32,
    0x00393939u32,
    0x002c2c2cu32,
    0x00a6a6a6u32,
    0x00303030u32,
    0x00e5e5e5u32,
    0x00444444u32,
    0x00fdfdfdu32,
    0x00888888u32,
    0x009f9f9fu32,
    0x00656565u32,
    0x00878787u32,
    0x006b6b6bu32,
    0x00f4f4f4u32,
    0x00232323u32,
    0x00484848u32,
    0x00101010u32,
    0x00d1d1d1u32,
    0x00515151u32,
    0x00c0c0c0u32,
    0x00f9f9f9u32,
    0x00d2d2d2u32,
    0x00a0a0a0u32,
    0x00555555u32,
    0x00a1a1a1u32,
    0x00414141u32,
    0x00fafafau32,
    0x00434343u32,
    0x00131313u32,
    0x00c4c4c4u32,
    0x002f2f2fu32,
    0x00a8a8a8u32,
    0x00b6b6b6u32,
    0x003c3c3cu32,
    0x002b2b2bu32,
    0x00c1c1c1u32,
    0x00ffffffu32,
    0x00c8c8c8u32,
    0x00a5a5a5u32,
    0x00202020u32,
    0x00898989u32,
    0x00000000u32,
    0x00909090u32,
    0x00474747u32,
    0x00efefefu32,
    0x00eaeaeau32,
    0x00b7b7b7u32,
    0x00151515u32,
    0x00060606u32,
    0x00cdcdcdu32,
    0x00b5b5b5u32,
    0x00121212u32,
    0x007e7e7eu32,
    0x00bbbbbbu32,
    0x00292929u32,
    0x000f0f0fu32,
    0x00b8b8b8u32,
    0x00070707u32,
    0x00040404u32,
    0x009b9b9bu32,
    0x00949494u32,
    0x00212121u32,
    0x00666666u32,
    0x00e6e6e6u32,
    0x00cececeu32,
    0x00edededu32,
    0x00e7e7e7u32,
    0x003b3b3bu32,
    0x00fefefeu32,
    0x007f7f7fu32,
    0x00c5c5c5u32,
    0x00a4a4a4u32,
    0x00373737u32,
    0x00b1b1b1u32,
    0x004c4c4cu32,
    0x00919191u32,
    0x006e6e6eu32,
    0x008d8d8du32,
    0x00767676u32,
    0x00030303u32,
    0x002d2d2du32,
    0x00dededeu32,
    0x00969696u32,
    0x00262626u32,
    0x007d7d7du32,
    0x00c6c6c6u32,
    0x005c5c5cu32,
    0x00d3d3d3u32,
    0x00f2f2f2u32,
    0x004f4f4fu32,
    0x00191919u32,
    0x003f3f3fu32,
    0x00dcdcdcu32,
    0x00797979u32,
    0x001d1d1du32,
    0x00525252u32,
    0x00ebebebu32,
    0x00f3f3f3u32,
    0x006d6d6du32,
    0x005e5e5eu32,
    0x00fbfbfbu32,
    0x00696969u32,
    0x00b2b2b2u32,
    0x00f0f0f0u32,
    0x00313131u32,
    0x000c0c0cu32,
    0x00d4d4d4u32,
    0x00cfcfcfu32,
    0x008c8c8cu32,
    0x00e2e2e2u32,
    0x00757575u32,
    0x00a9a9a9u32,
    0x004a4a4au32,
    0x00575757u32,
    0x00848484u32,
    0x00111111u32,
    0x00454545u32,
    0x001b1b1bu32,
    0x00f5f5f5u32,
    0x00e4e4e4u32,
    0x000e0e0eu32,
    0x00737373u32,
    0x00aaaaaau32,
    0x00f1f1f1u32,
    0x00ddddddu32,
    0x00595959u32,
    0x00141414u32,
    0x006c6c6cu32,
    0x00929292u32,
    0x00545454u32,
    0x00d0d0d0u32,
    0x00787878u32,
    0x00707070u32,
    0x00e3e3e3u32,
    0x00494949u32,
    0x00808080u32,
    0x00505050u32,
    0x00a7a7a7u32,
    0x00f6f6f6u32,
    0x00777777u32,
    0x00939393u32,
    0x00868686u32,
    0x00838383u32,
    0x002a2a2au32,
    0x00c7c7c7u32,
    0x005b5b5bu32,
    0x00e9e9e9u32,
    0x00eeeeeeu32,
    0x008f8f8fu32,
    0x00010101u32,
    0x003d3d3du32,
];

// camellia_sp3033 (crypto/camellia_generic.c:154-219).
const SP3033: [u32; 256] = [
    0x38003838u32,
    0x41004141u32,
    0x16001616u32,
    0x76007676u32,
    0xd900d9d9u32,
    0x93009393u32,
    0x60006060u32,
    0xf200f2f2u32,
    0x72007272u32,
    0xc200c2c2u32,
    0xab00ababu32,
    0x9a009a9au32,
    0x75007575u32,
    0x06000606u32,
    0x57005757u32,
    0xa000a0a0u32,
    0x91009191u32,
    0xf700f7f7u32,
    0xb500b5b5u32,
    0xc900c9c9u32,
    0xa200a2a2u32,
    0x8c008c8cu32,
    0xd200d2d2u32,
    0x90009090u32,
    0xf600f6f6u32,
    0x07000707u32,
    0xa700a7a7u32,
    0x27002727u32,
    0x8e008e8eu32,
    0xb200b2b2u32,
    0x49004949u32,
    0xde00dedeu32,
    0x43004343u32,
    0x5c005c5cu32,
    0xd700d7d7u32,
    0xc700c7c7u32,
    0x3e003e3eu32,
    0xf500f5f5u32,
    0x8f008f8fu32,
    0x67006767u32,
    0x1f001f1fu32,
    0x18001818u32,
    0x6e006e6eu32,
    0xaf00afafu32,
    0x2f002f2fu32,
    0xe200e2e2u32,
    0x85008585u32,
    0x0d000d0du32,
    0x53005353u32,
    0xf000f0f0u32,
    0x9c009c9cu32,
    0x65006565u32,
    0xea00eaeau32,
    0xa300a3a3u32,
    0xae00aeaeu32,
    0x9e009e9eu32,
    0xec00ececu32,
    0x80008080u32,
    0x2d002d2du32,
    0x6b006b6bu32,
    0xa800a8a8u32,
    0x2b002b2bu32,
    0x36003636u32,
    0xa600a6a6u32,
    0xc500c5c5u32,
    0x86008686u32,
    0x4d004d4du32,
    0x33003333u32,
    0xfd00fdfdu32,
    0x66006666u32,
    0x58005858u32,
    0x96009696u32,
    0x3a003a3au32,
    0x09000909u32,
    0x95009595u32,
    0x10001010u32,
    0x78007878u32,
    0xd800d8d8u32,
    0x42004242u32,
    0xcc00ccccu32,
    0xef00efefu32,
    0x26002626u32,
    0xe500e5e5u32,
    0x61006161u32,
    0x1a001a1au32,
    0x3f003f3fu32,
    0x3b003b3bu32,
    0x82008282u32,
    0xb600b6b6u32,
    0xdb00dbdbu32,
    0xd400d4d4u32,
    0x98009898u32,
    0xe800e8e8u32,
    0x8b008b8bu32,
    0x02000202u32,
    0xeb00ebebu32,
    0x0a000a0au32,
    0x2c002c2cu32,
    0x1d001d1du32,
    0xb000b0b0u32,
    0x6f006f6fu32,
    0x8d008d8du32,
    0x88008888u32,
    0x0e000e0eu32,
    0x19001919u32,
    0x87008787u32,
    0x4e004e4eu32,
    0x0b000b0bu32,
    0xa900a9a9u32,
    0x0c000c0cu32,
    0x79007979u32,
    0x11001111u32,
    0x7f007f7fu32,
    0x22002222u32,
    0xe700e7e7u32,
    0x59005959u32,
    0xe100e1e1u32,
    0xda00dadau32,
    0x3d003d3du32,
    0xc800c8c8u32,
    0x12001212u32,
    0x04000404u32,
    0x74007474u32,
    0x54005454u32,
    0x30003030u32,
    0x7e007e7eu32,
    0xb400b4b4u32,
    0x28002828u32,
    0x55005555u32,
    0x68006868u32,
    0x50005050u32,
    0xbe00bebeu32,
    0xd000d0d0u32,
    0xc400c4c4u32,
    0x31003131u32,
    0xcb00cbcbu32,
    0x2a002a2au32,
    0xad00adadu32,
    0x0f000f0fu32,
    0xca00cacau32,
    0x70007070u32,
    0xff00ffffu32,
    0x32003232u32,
    0x69006969u32,
    0x08000808u32,
    0x62006262u32,
    0x00000000u32,
    0x24002424u32,
    0xd100d1d1u32,
    0xfb00fbfbu32,
    0xba00babau32,
    0xed00ededu32,
    0x45004545u32,
    0x81008181u32,
    0x73007373u32,
    0x6d006d6du32,
    0x84008484u32,
    0x9f009f9fu32,
    0xee00eeeeu32,
    0x4a004a4au32,
    0xc300c3c3u32,
    0x2e002e2eu32,
    0xc100c1c1u32,
    0x01000101u32,
    0xe600e6e6u32,
    0x25002525u32,
    0x48004848u32,
    0x99009999u32,
    0xb900b9b9u32,
    0xb300b3b3u32,
    0x7b007b7bu32,
    0xf900f9f9u32,
    0xce00ceceu32,
    0xbf00bfbfu32,
    0xdf00dfdfu32,
    0x71007171u32,
    0x29002929u32,
    0xcd00cdcdu32,
    0x6c006c6cu32,
    0x13001313u32,
    0x64006464u32,
    0x9b009b9bu32,
    0x63006363u32,
    0x9d009d9du32,
    0xc000c0c0u32,
    0x4b004b4bu32,
    0xb700b7b7u32,
    0xa500a5a5u32,
    0x89008989u32,
    0x5f005f5fu32,
    0xb100b1b1u32,
    0x17001717u32,
    0xf400f4f4u32,
    0xbc00bcbcu32,
    0xd300d3d3u32,
    0x46004646u32,
    0xcf00cfcfu32,
    0x37003737u32,
    0x5e005e5eu32,
    0x47004747u32,
    0x94009494u32,
    0xfa00fafau32,
    0xfc00fcfcu32,
    0x5b005b5bu32,
    0x97009797u32,
    0xfe00fefeu32,
    0x5a005a5au32,
    0xac00acacu32,
    0x3c003c3cu32,
    0x4c004c4cu32,
    0x03000303u32,
    0x35003535u32,
    0xf300f3f3u32,
    0x23002323u32,
    0xb800b8b8u32,
    0x5d005d5du32,
    0x6a006a6au32,
    0x92009292u32,
    0xd500d5d5u32,
    0x21002121u32,
    0x44004444u32,
    0x51005151u32,
    0xc600c6c6u32,
    0x7d007d7du32,
    0x39003939u32,
    0x83008383u32,
    0xdc00dcdcu32,
    0xaa00aaaau32,
    0x7c007c7cu32,
    0x77007777u32,
    0x56005656u32,
    0x05000505u32,
    0x1b001b1bu32,
    0xa400a4a4u32,
    0x15001515u32,
    0x34003434u32,
    0x1e001e1eu32,
    0x1c001c1cu32,
    0xf800f8f8u32,
    0x52005252u32,
    0x20002020u32,
    0x14001414u32,
    0xe900e9e9u32,
    0xbd00bdbdu32,
    0xdd00ddddu32,
    0xe400e4e4u32,
    0xa100a1a1u32,
    0xe000e0e0u32,
    0x8a008a8au32,
    0xf100f1f1u32,
    0xd600d6d6u32,
    0x7a007a7au32,
    0xbb00bbbbu32,
    0xe300e3e3u32,
    0x40004040u32,
    0x4f004f4fu32,
];

// camellia_sp4404 (crypto/camellia_generic.c:221-286).
const SP4404: [u32; 256] = [
    0x70700070u32,
    0x2c2c002cu32,
    0xb3b300b3u32,
    0xc0c000c0u32,
    0xe4e400e4u32,
    0x57570057u32,
    0xeaea00eau32,
    0xaeae00aeu32,
    0x23230023u32,
    0x6b6b006bu32,
    0x45450045u32,
    0xa5a500a5u32,
    0xeded00edu32,
    0x4f4f004fu32,
    0x1d1d001du32,
    0x92920092u32,
    0x86860086u32,
    0xafaf00afu32,
    0x7c7c007cu32,
    0x1f1f001fu32,
    0x3e3e003eu32,
    0xdcdc00dcu32,
    0x5e5e005eu32,
    0x0b0b000bu32,
    0xa6a600a6u32,
    0x39390039u32,
    0xd5d500d5u32,
    0x5d5d005du32,
    0xd9d900d9u32,
    0x5a5a005au32,
    0x51510051u32,
    0x6c6c006cu32,
    0x8b8b008bu32,
    0x9a9a009au32,
    0xfbfb00fbu32,
    0xb0b000b0u32,
    0x74740074u32,
    0x2b2b002bu32,
    0xf0f000f0u32,
    0x84840084u32,
    0xdfdf00dfu32,
    0xcbcb00cbu32,
    0x34340034u32,
    0x76760076u32,
    0x6d6d006du32,
    0xa9a900a9u32,
    0xd1d100d1u32,
    0x04040004u32,
    0x14140014u32,
    0x3a3a003au32,
    0xdede00deu32,
    0x11110011u32,
    0x32320032u32,
    0x9c9c009cu32,
    0x53530053u32,
    0xf2f200f2u32,
    0xfefe00feu32,
    0xcfcf00cfu32,
    0xc3c300c3u32,
    0x7a7a007au32,
    0x24240024u32,
    0xe8e800e8u32,
    0x60600060u32,
    0x69690069u32,
    0xaaaa00aau32,
    0xa0a000a0u32,
    0xa1a100a1u32,
    0x62620062u32,
    0x54540054u32,
    0x1e1e001eu32,
    0xe0e000e0u32,
    0x64640064u32,
    0x10100010u32,
    0x00000000u32,
    0xa3a300a3u32,
    0x75750075u32,
    0x8a8a008au32,
    0xe6e600e6u32,
    0x09090009u32,
    0xdddd00ddu32,
    0x87870087u32,
    0x83830083u32,
    0xcdcd00cdu32,
    0x90900090u32,
    0x73730073u32,
    0xf6f600f6u32,
    0x9d9d009du32,
    0xbfbf00bfu32,
    0x52520052u32,
    0xd8d800d8u32,
    0xc8c800c8u32,
    0xc6c600c6u32,
    0x81810081u32,
    0x6f6f006fu32,
    0x13130013u32,
    0x63630063u32,
    0xe9e900e9u32,
    0xa7a700a7u32,
    0x9f9f009fu32,
    0xbcbc00bcu32,
    0x29290029u32,
    0xf9f900f9u32,
    0x2f2f002fu32,
    0xb4b400b4u32,
    0x78780078u32,
    0x06060006u32,
    0xe7e700e7u32,
    0x71710071u32,
    0xd4d400d4u32,
    0xabab00abu32,
    0x88880088u32,
    0x8d8d008du32,
    0x72720072u32,
    0xb9b900b9u32,
    0xf8f800f8u32,
    0xacac00acu32,
    0x36360036u32,
    0x2a2a002au32,
    0x3c3c003cu32,
    0xf1f100f1u32,
    0x40400040u32,
    0xd3d300d3u32,
    0xbbbb00bbu32,
    0x43430043u32,
    0x15150015u32,
    0xadad00adu32,
    0x77770077u32,
    0x80800080u32,
    0x82820082u32,
    0xecec00ecu32,
    0x27270027u32,
    0xe5e500e5u32,
    0x85850085u32,
    0x35350035u32,
    0x0c0c000cu32,
    0x41410041u32,
    0xefef00efu32,
    0x93930093u32,
    0x19190019u32,
    0x21210021u32,
    0x0e0e000eu32,
    0x4e4e004eu32,
    0x65650065u32,
    0xbdbd00bdu32,
    0xb8b800b8u32,
    0x8f8f008fu32,
    0xebeb00ebu32,
    0xcece00ceu32,
    0x30300030u32,
    0x5f5f005fu32,
    0xc5c500c5u32,
    0x1a1a001au32,
    0xe1e100e1u32,
    0xcaca00cau32,
    0x47470047u32,
    0x3d3d003du32,
    0x01010001u32,
    0xd6d600d6u32,
    0x56560056u32,
    0x4d4d004du32,
    0x0d0d000du32,
    0x66660066u32,
    0xcccc00ccu32,
    0x2d2d002du32,
    0x12120012u32,
    0x20200020u32,
    0xb1b100b1u32,
    0x99990099u32,
    0x4c4c004cu32,
    0xc2c200c2u32,
    0x7e7e007eu32,
    0x05050005u32,
    0xb7b700b7u32,
    0x31310031u32,
    0x17170017u32,
    0xd7d700d7u32,
    0x58580058u32,
    0x61610061u32,
    0x1b1b001bu32,
    0x1c1c001cu32,
    0x0f0f000fu32,
    0x16160016u32,
    0x18180018u32,
    0x22220022u32,
    0x44440044u32,
    0xb2b200b2u32,
    0xb5b500b5u32,
    0x91910091u32,
    0x08080008u32,
    0xa8a800a8u32,
    0xfcfc00fcu32,
    0x50500050u32,
    0xd0d000d0u32,
    0x7d7d007du32,
    0x89890089u32,
    0x97970097u32,
    0x5b5b005bu32,
    0x95950095u32,
    0xffff00ffu32,
    0xd2d200d2u32,
    0xc4c400c4u32,
    0x48480048u32,
    0xf7f700f7u32,
    0xdbdb00dbu32,
    0x03030003u32,
    0xdada00dau32,
    0x3f3f003fu32,
    0x94940094u32,
    0x5c5c005cu32,
    0x02020002u32,
    0x4a4a004au32,
    0x33330033u32,
    0x67670067u32,
    0xf3f300f3u32,
    0x7f7f007fu32,
    0xe2e200e2u32,
    0x9b9b009bu32,
    0x26260026u32,
    0x37370037u32,
    0x3b3b003bu32,
    0x96960096u32,
    0x4b4b004bu32,
    0xbebe00beu32,
    0x2e2e002eu32,
    0x79790079u32,
    0x8c8c008cu32,
    0x6e6e006eu32,
    0x8e8e008eu32,
    0xf5f500f5u32,
    0xb6b600b6u32,
    0xfdfd00fdu32,
    0x59590059u32,
    0x98980098u32,
    0x6a6a006au32,
    0x46460046u32,
    0xbaba00bau32,
    0x25250025u32,
    0x42420042u32,
    0xa2a200a2u32,
    0xfafa00fau32,
    0x07070007u32,
    0x55550055u32,
    0xeeee00eeu32,
    0x0a0a000au32,
    0x49490049u32,
    0x68680068u32,
    0x38380038u32,
    0xa4a400a4u32,
    0x28280028u32,
    0x7b7b007bu32,
    0xc9c900c9u32,
    0xc1c100c1u32,
    0xe3e300e3u32,
    0xf4f400f4u32,
    0xc7c700c7u32,
    0x9e9e009eu32,
];

// CAMELLIA_SIGMA1L..CAMELLIA_SIGMA6R (crypto/camellia_generic.c:303-314).
const SIGMA1L: u32 = 0xA09E667F;
const SIGMA1R: u32 = 0x3BCC908B;
const SIGMA2L: u32 = 0xB67AE858;
const SIGMA2R: u32 = 0x4CAA73B2;
const SIGMA3L: u32 = 0xC6EF372F;
const SIGMA3R: u32 = 0xE94F82BE;
const SIGMA4L: u32 = 0x54FF53A5;
const SIGMA4R: u32 = 0xF1D36F1C;
const SIGMA5L: u32 = 0x10E527FA;
const SIGMA5R: u32 = 0xDE682D1D;
const SIGMA6L: u32 = 0xB05688C2;
const SIGMA6R: u32 = 0xB3E6C1FD;

// The tfm context (struct camellia_ctx, crypto/camellia_generic.c:954-957):
// int key_length followed by u32 key_table[TABLE_BYTE_LEN / 4]. File-local
// in C, so bindgen cannot see it and the 276-byte layout is mirrored here.
#[repr(C)]
struct CamelliaCtx {
    key_length: c_int,
    key_table: [u32; TABLE_BYTE_LEN / 4],
}

// ROLDQ (crypto/camellia_generic.c:319-325): rotate the 128-bit value
// (ll, lr, rl, rr) left by bits; the C unsigned adds wrap.
fn roldq(ll: &mut u32, lr: &mut u32, rl: &mut u32, rr: &mut u32, bits: u32) {
    let w0 = *ll;
    *ll = (*ll << bits).wrapping_add(*lr >> (32 - bits));
    *lr = (*lr << bits).wrapping_add(*rl >> (32 - bits));
    *rl = (*rl << bits).wrapping_add(*rr >> (32 - bits));
    *rr = (*rr << bits).wrapping_add(w0 >> (32 - bits));
}

// ROLDQo32 (crypto/camellia_generic.c:327-334): the ROLDQ variant for
// rotate counts above 32.
fn roldqo32(ll: &mut u32, lr: &mut u32, rl: &mut u32, rr: &mut u32, bits: u32) {
    let w0 = *ll;
    let w1 = *lr;
    *ll = (*lr << (bits - 32)).wrapping_add(*rl >> (64 - bits));
    *lr = (*rl << (bits - 32)).wrapping_add(*rr >> (64 - bits));
    *rl = (*rr << (bits - 32)).wrapping_add(w0 >> (64 - bits));
    *rr = (w0 << (bits - 32)).wrapping_add(w1 >> (64 - bits));
}

// CAMELLIA_F (crypto/camellia_generic.c:336-352): one F step on (xl, xr);
// returns the new pair as (yl, yr).
fn camellia_f(xl: u32, xr: u32, kl: u32, kr: u32) -> (u32, u32) {
    let il = xl ^ kl;
    let ir = xr ^ kr;
    let t0 = il >> 16;
    let t1 = ir >> 16;
    let mut yl = SP1110[(ir & 0xff) as usize]
        ^ SP0222[((t1 >> 8) & 0xff) as usize]
        ^ SP3033[(t1 & 0xff) as usize]
        ^ SP4404[((ir >> 8) & 0xff) as usize];
    let mut yr = SP1110[((t0 >> 8) & 0xff) as usize]
        ^ SP0222[(t0 & 0xff) as usize]
        ^ SP3033[((il >> 8) & 0xff) as usize]
        ^ SP4404[(il & 0xff) as usize];
    yl ^= yr;
    yr = yr.rotate_right(8);
    yr ^= yl;
    (yl, yr)
}

// get_unaligned_be32(include/asm-generic/unaligned.h): read a big-endian
// u32 at an unaligned offset in a byte slice.
fn read_be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

// camellia_setup_tail (crypto/camellia_generic.c:357-535); subkey is the
// key_table with SUBKEY_L(i) = subkey[2 * i] and SUBKEY_R(i) = subkey[2 * i
// + 1] (:354-355).
fn camellia_setup_tail(subkey: &mut [u32], subl: &mut [u32], subr: &mut [u32], max: usize) {
    let mut dw: u32;
    let mut tl: u32;
    let mut tr: u32;
    let mut kw4l: u32;
    let mut kw4r: u32;

    // absorb kw2 to other subkeys
    // round 2
    subl[3] ^= subl[1];
    subr[3] ^= subr[1];
    // round 4
    subl[5] ^= subl[1];
    subr[5] ^= subr[1];
    // round 6
    subl[7] ^= subl[1];
    subr[7] ^= subr[1];
    subl[1] ^= subr[1] & !subr[9];
    dw = subl[1] & subl[9];
    subr[1] ^= dw.rotate_left(1); // modified for FLinv(kl2)
    subl[11] ^= subl[1]; // round 8
    subr[11] ^= subr[1];
    // round 10
    subl[13] ^= subl[1];
    subr[13] ^= subr[1];
    // round 12
    subl[15] ^= subl[1];
    subr[15] ^= subr[1];
    subl[1] ^= subr[1] & !subr[17];
    dw = subl[1] & subl[17];
    subr[1] ^= dw.rotate_left(1); // modified for FLinv(kl4)
    subl[19] ^= subl[1]; // round 14
    subr[19] ^= subr[1];
    // round 16
    subl[21] ^= subl[1];
    subr[21] ^= subr[1];
    // round 18
    subl[23] ^= subl[1];
    subr[23] ^= subr[1];
    if max == 24 {
        // kw3
        subl[24] ^= subl[1];
        subr[24] ^= subr[1];

        // absorb kw4 to other subkeys
        kw4l = subl[25];
        kw4r = subr[25];
    } else {
        subl[1] ^= subr[1] & !subr[25];
        dw = subl[1] & subl[25];
        subr[1] ^= dw.rotate_left(1); // modified for FLinv(kl6)
        subl[27] ^= subl[1]; // round 20
        subr[27] ^= subr[1];
        // round 22
        subl[29] ^= subl[1];
        subr[29] ^= subr[1];
        // round 24
        subl[31] ^= subl[1];
        subr[31] ^= subr[1];
        // kw3
        subl[32] ^= subl[1];
        subr[32] ^= subr[1];

        // absorb kw4 to other subkeys
        kw4l = subl[33];
        kw4r = subr[33];
        // round 23
        subl[30] ^= kw4l;
        subr[30] ^= kw4r;
        // round 21
        subl[28] ^= kw4l;
        subr[28] ^= kw4r;
        // round 19
        subl[26] ^= kw4l;
        subr[26] ^= kw4r;
        kw4l ^= kw4r & !subr[24];
        dw = kw4l & subl[24];
        kw4r ^= dw.rotate_left(1); // modified for FL(kl5)
    }
    // round 17
    subl[22] ^= kw4l;
    subr[22] ^= kw4r;
    // round 15
    subl[20] ^= kw4l;
    subr[20] ^= kw4r;
    // round 13
    subl[18] ^= kw4l;
    subr[18] ^= kw4r;
    kw4l ^= kw4r & !subr[16];
    dw = kw4l & subl[16];
    kw4r ^= dw.rotate_left(1); // modified for FL(kl3)
    subl[14] ^= kw4l; // round 11
    subr[14] ^= kw4r;
    // round 9
    subl[12] ^= kw4l;
    subr[12] ^= kw4r;
    // round 7
    subl[10] ^= kw4l;
    subr[10] ^= kw4r;
    kw4l ^= kw4r & !subr[8];
    dw = kw4l & subl[8];
    kw4r ^= dw.rotate_left(1); // modified for FL(kl1)
    subl[6] ^= kw4l; // round 5
    subr[6] ^= kw4r;
    // round 3
    subl[4] ^= kw4l;
    subr[4] ^= kw4r;
    // round 1
    subl[2] ^= kw4l;
    subr[2] ^= kw4r;
    // kw1
    subl[0] ^= kw4l;
    subr[0] ^= kw4r;

    // key XOR is end of F-function
    subkey[0] = subl[0] ^ subl[2]; // kw1
    subkey[1] = subr[0] ^ subr[2];
    subkey[4] = subl[3]; // round 1
    subkey[5] = subr[3];
    subkey[6] = subl[2] ^ subl[4]; // round 2
    subkey[7] = subr[2] ^ subr[4];
    subkey[8] = subl[3] ^ subl[5]; // round 3
    subkey[9] = subr[3] ^ subr[5];
    subkey[10] = subl[4] ^ subl[6]; // round 4
    subkey[11] = subr[4] ^ subr[6];
    subkey[12] = subl[5] ^ subl[7]; // round 5
    subkey[13] = subr[5] ^ subr[7];
    tl = subl[10] ^ (subr[10] & !subr[8]);
    dw = tl & subl[8]; // FL(kl1)
    tr = subr[10] ^ dw.rotate_left(1);
    subkey[14] = subl[6] ^ tl; // round 6
    subkey[15] = subr[6] ^ tr;
    subkey[16] = subl[8]; // FL(kl1)
    subkey[17] = subr[8];
    subkey[18] = subl[9]; // FLinv(kl2)
    subkey[19] = subr[9];
    tl = subl[7] ^ (subr[7] & !subr[9]);
    dw = tl & subl[9]; // FLinv(kl2)
    tr = subr[7] ^ dw.rotate_left(1);
    subkey[20] = tl ^ subl[11]; // round 7
    subkey[21] = tr ^ subr[11];
    subkey[22] = subl[10] ^ subl[12]; // round 8
    subkey[23] = subr[10] ^ subr[12];
    subkey[24] = subl[11] ^ subl[13]; // round 9
    subkey[25] = subr[11] ^ subr[13];
    subkey[26] = subl[12] ^ subl[14]; // round 10
    subkey[27] = subr[12] ^ subr[14];
    subkey[28] = subl[13] ^ subl[15]; // round 11
    subkey[29] = subr[13] ^ subr[15];
    tl = subl[18] ^ (subr[18] & !subr[16]);
    dw = tl & subl[16]; // FL(kl3)
    tr = subr[18] ^ dw.rotate_left(1);
    subkey[30] = subl[14] ^ tl; // round 12
    subkey[31] = subr[14] ^ tr;
    subkey[32] = subl[16]; // FL(kl3)
    subkey[33] = subr[16];
    subkey[34] = subl[17]; // FLinv(kl4)
    subkey[35] = subr[17];
    tl = subl[15] ^ (subr[15] & !subr[17]);
    dw = tl & subl[17]; // FLinv(kl4)
    tr = subr[15] ^ dw.rotate_left(1);
    subkey[36] = tl ^ subl[19]; // round 13
    subkey[37] = tr ^ subr[19];
    subkey[38] = subl[18] ^ subl[20]; // round 14
    subkey[39] = subr[18] ^ subr[20];
    subkey[40] = subl[19] ^ subl[21]; // round 15
    subkey[41] = subr[19] ^ subr[21];
    subkey[42] = subl[20] ^ subl[22]; // round 16
    subkey[43] = subr[20] ^ subr[22];
    subkey[44] = subl[21] ^ subl[23]; // round 17
    subkey[45] = subr[21] ^ subr[23];
    if max == 24 {
        subkey[46] = subl[22]; // round 18
        subkey[47] = subr[22];
        subkey[48] = subl[24] ^ subl[23]; // kw3
        subkey[49] = subr[24] ^ subr[23];
    } else {
        tl = subl[26] ^ (subr[26] & !subr[24]);
        dw = tl & subl[24]; // FL(kl5)
        tr = subr[26] ^ dw.rotate_left(1);
        subkey[46] = subl[22] ^ tl; // round 18
        subkey[47] = subr[22] ^ tr;
        subkey[48] = subl[24]; // FL(kl5)
        subkey[49] = subr[24];
        subkey[50] = subl[25]; // FLinv(kl6)
        subkey[51] = subr[25];
        tl = subl[23] ^ (subr[23] & !subr[25]);
        dw = tl & subl[25]; // FLinv(kl6)
        tr = subr[23] ^ dw.rotate_left(1);
        subkey[52] = tl ^ subl[27]; // round 19
        subkey[53] = tr ^ subr[27];
        subkey[54] = subl[26] ^ subl[28]; // round 20
        subkey[55] = subr[26] ^ subr[28];
        subkey[56] = subl[27] ^ subl[29]; // round 21
        subkey[57] = subr[27] ^ subr[29];
        subkey[58] = subl[28] ^ subl[30]; // round 22
        subkey[59] = subr[28] ^ subr[30];
        subkey[60] = subl[29] ^ subl[31]; // round 23
        subkey[61] = subr[29] ^ subr[31];
        subkey[62] = subl[30]; // round 24
        subkey[63] = subr[30];
        subkey[64] = subl[32] ^ subl[31]; // kw3
        subkey[65] = subr[32] ^ subr[31];
    }
}

// camellia_setup128 (crypto/camellia_generic.c:537-641).
fn camellia_setup128(key: &[u8], subkey: &mut [u32]) {
    let mut kll: u32;
    let mut klr: u32;
    let mut krl: u32;
    let mut krr: u32;
    let mut w0: u32;
    let mut w1: u32;
    let mut subl = [0u32; 26];
    let mut subr = [0u32; 26];

    // k == kll || klr || krl || krr (|| is concatenation)
    kll = read_be32(key, 0);
    klr = read_be32(key, 4);
    krl = read_be32(key, 8);
    krr = read_be32(key, 12);

    // generate KL dependent subkeys
    // kw1
    subl[0] = kll;
    subr[0] = klr;
    // kw2
    subl[1] = krl;
    subr[1] = krr;
    // rotation left shift 15bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k3
    subl[4] = kll;
    subr[4] = klr;
    // k4
    subl[5] = krl;
    subr[5] = krr;
    // rotation left shift 15+30bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 30);
    // k7
    subl[10] = kll;
    subr[10] = klr;
    // k8
    subl[11] = krl;
    subr[11] = krr;
    // rotation left shift 15+30+15bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k10
    subl[13] = krl;
    subr[13] = krr;
    // rotation left shift 15+30+15+17 bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 17);
    // kl3
    subl[16] = kll;
    subr[16] = klr;
    // kl4
    subl[17] = krl;
    subr[17] = krr;
    // rotation left shift 15+30+15+17+17 bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 17);
    // k13
    subl[18] = kll;
    subr[18] = klr;
    // k14
    subl[19] = krl;
    subr[19] = krr;
    // rotation left shift 15+30+15+17+17+17 bit
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 17);
    // k17
    subl[22] = kll;
    subr[22] = klr;
    // k18
    subl[23] = krl;
    subr[23] = krr;

    // generate KA
    kll = subl[0];
    klr = subr[0];
    krl = subl[1];
    krr = subr[1];
    (w0, w1) = camellia_f(kll, klr, SIGMA1L, SIGMA1R);
    krl ^= w0;
    krr ^= w1;
    (kll, klr) = camellia_f(krl, krr, SIGMA2L, SIGMA2R);
    // current status == (kll, klr, w0, w1)
    (krl, krr) = camellia_f(kll, klr, SIGMA3L, SIGMA3R);
    krl ^= w0;
    krr ^= w1;
    (w0, w1) = camellia_f(krl, krr, SIGMA4L, SIGMA4R);
    kll ^= w0;
    klr ^= w1;

    // generate KA dependent subkeys
    // k1, k2
    subl[2] = kll;
    subr[2] = klr;
    subl[3] = krl;
    subr[3] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k5,k6
    subl[6] = kll;
    subr[6] = klr;
    subl[7] = krl;
    subr[7] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // kl1, kl2
    subl[8] = kll;
    subr[8] = klr;
    subl[9] = krl;
    subr[9] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k9
    subl[12] = kll;
    subr[12] = klr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k11, k12
    subl[14] = kll;
    subr[14] = klr;
    subl[15] = krl;
    subr[15] = krr;
    roldqo32(&mut kll, &mut klr, &mut krl, &mut krr, 34);
    // k15, k16
    subl[20] = kll;
    subr[20] = klr;
    subl[21] = krl;
    subr[21] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 17);
    // kw3, kw4
    subl[24] = kll;
    subr[24] = klr;
    subl[25] = krl;
    subr[25] = krr;

    camellia_setup_tail(subkey, &mut subl, &mut subr, 24);
}

// camellia_setup256 (crypto/camellia_generic.c:643-790).
fn camellia_setup256(key: &[u8], subkey: &mut [u32]) {
    let mut kll: u32;
    let mut klr: u32;
    let mut krl: u32;
    let mut krr: u32;
    let mut krll: u32;
    let mut krlr: u32;
    let mut krrl: u32;
    let mut krrr: u32;
    let mut w0: u32;
    let mut w1: u32;
    let mut subl = [0u32; 34];
    let mut subr = [0u32; 34];

    // key = (kll || klr || krl || krr || krll || krlr || krrl || krrr)
    kll = read_be32(key, 0);
    klr = read_be32(key, 4);
    krl = read_be32(key, 8);
    krr = read_be32(key, 12);
    krll = read_be32(key, 16);
    krlr = read_be32(key, 20);
    krrl = read_be32(key, 24);
    krrr = read_be32(key, 28);

    // generate KL dependent subkeys
    // kw1
    subl[0] = kll;
    subr[0] = klr;
    // kw2
    subl[1] = krl;
    subr[1] = krr;
    roldqo32(&mut kll, &mut klr, &mut krl, &mut krr, 45);
    // k9
    subl[12] = kll;
    subr[12] = klr;
    // k10
    subl[13] = krl;
    subr[13] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // kl3
    subl[16] = kll;
    subr[16] = klr;
    // kl4
    subl[17] = krl;
    subr[17] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 17);
    // k17
    subl[22] = kll;
    subr[22] = klr;
    // k18
    subl[23] = krl;
    subr[23] = krr;
    roldqo32(&mut kll, &mut klr, &mut krl, &mut krr, 34);
    // k23
    subl[30] = kll;
    subr[30] = klr;
    // k24
    subl[31] = krl;
    subr[31] = krr;

    // generate KR dependent subkeys
    roldq(&mut krll, &mut krlr, &mut krrl, &mut krrr, 15);
    // k3
    subl[4] = krll;
    subr[4] = krlr;
    // k4
    subl[5] = krrl;
    subr[5] = krrr;
    roldq(&mut krll, &mut krlr, &mut krrl, &mut krrr, 15);
    // kl1
    subl[8] = krll;
    subr[8] = krlr;
    // kl2
    subl[9] = krrl;
    subr[9] = krrr;
    roldq(&mut krll, &mut krlr, &mut krrl, &mut krrr, 30);
    // k13
    subl[18] = krll;
    subr[18] = krlr;
    // k14
    subl[19] = krrl;
    subr[19] = krrr;
    roldqo32(&mut krll, &mut krlr, &mut krrl, &mut krrr, 34);
    // k19
    subl[26] = krll;
    subr[26] = krlr;
    // k20
    subl[27] = krrl;
    subr[27] = krrr;
    roldqo32(&mut krll, &mut krlr, &mut krrl, &mut krrr, 34);

    // generate KA
    kll = subl[0] ^ krll;
    klr = subr[0] ^ krlr;
    krl = subl[1] ^ krrl;
    krr = subr[1] ^ krrr;
    (w0, w1) = camellia_f(kll, klr, SIGMA1L, SIGMA1R);
    krl ^= w0;
    krr ^= w1;
    (kll, klr) = camellia_f(krl, krr, SIGMA2L, SIGMA2R);
    kll ^= krll;
    klr ^= krlr;
    (krl, krr) = camellia_f(kll, klr, SIGMA3L, SIGMA3R);
    krl ^= w0 ^ krrl;
    krr ^= w1 ^ krrr;
    (w0, w1) = camellia_f(krl, krr, SIGMA4L, SIGMA4R);
    kll ^= w0;
    klr ^= w1;

    // generate KB
    krll ^= kll;
    krlr ^= klr;
    krrl ^= krl;
    krrr ^= krr;
    (w0, w1) = camellia_f(krll, krlr, SIGMA5L, SIGMA5R);
    krrl ^= w0;
    krrr ^= w1;
    (w0, w1) = camellia_f(krrl, krrr, SIGMA6L, SIGMA6R);
    krll ^= w0;
    krlr ^= w1;

    // generate KA dependent subkeys
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 15);
    // k5
    subl[6] = kll;
    subr[6] = klr;
    // k6
    subl[7] = krl;
    subr[7] = krr;
    roldq(&mut kll, &mut klr, &mut krl, &mut krr, 30);
    // k11
    subl[14] = kll;
    subr[14] = klr;
    // k12
    subl[15] = krl;
    subr[15] = krr;
    // rotation left shift 32bit
    // kl5
    subl[24] = klr;
    subr[24] = krl;
    // kl6
    subl[25] = krr;
    subr[25] = kll;
    // rotation left shift 49 from k11,k12 -> k21,k22
    roldqo32(&mut kll, &mut klr, &mut krl, &mut krr, 49);
    // k21
    subl[28] = kll;
    subr[28] = klr;
    // k22
    subl[29] = krl;
    subr[29] = krr;

    // generate KB dependent subkeys
    // k1
    subl[2] = krll;
    subr[2] = krlr;
    // k2
    subl[3] = krrl;
    subr[3] = krrr;
    roldq(&mut krll, &mut krlr, &mut krrl, &mut krrr, 30);
    // k7
    subl[10] = krll;
    subr[10] = krlr;
    // k8
    subl[11] = krrl;
    subr[11] = krrr;
    roldq(&mut krll, &mut krlr, &mut krrl, &mut krrr, 30);
    // k15
    subl[20] = krll;
    subr[20] = krlr;
    // k16
    subl[21] = krrl;
    subr[21] = krrr;
    roldqo32(&mut krll, &mut krlr, &mut krrl, &mut krrr, 51);
    // kw3
    subl[32] = krll;
    subr[32] = krlr;
    // kw4
    subl[33] = krrl;
    subr[33] = krrr;

    camellia_setup_tail(subkey, &mut subl, &mut subr, 32);
}

// camellia_setup192 (crypto/camellia_generic.c:792-805): pad the 24-byte
// key with the complement of its last two words and run setup256.
fn camellia_setup192(key: &[u8], subkey: &mut [u32]) {
    let mut kk = [0u8; 32];

    kk[..24].copy_from_slice(&key[..24]);
    let krll = read_be32(key, 16);
    let krlr = read_be32(key, 20);
    let krrl = !krll;
    let krrr = !krlr;
    kk[24..28].copy_from_slice(&krrl.to_be_bytes());
    kk[28..32].copy_from_slice(&krrr.to_be_bytes());
    camellia_setup256(&kk, subkey);
}

// CAMELLIA_FLS (crypto/camellia_generic.c:811-824): the FL/FLinv layer;
// all four words are updated.
fn camellia_fls(
    mut ll: u32,
    mut lr: u32,
    mut rl: u32,
    mut rr: u32,
    kll: u32,
    klr: u32,
    krl: u32,
    krr: u32,
) -> (u32, u32, u32, u32) {
    let mut t0 = kll;
    let mut t2 = krr;
    t0 &= ll;
    t2 |= rr;
    rl ^= t2;
    lr ^= t0.rotate_left(1);
    let mut t3 = krl;
    let mut t1 = klr;
    t3 &= rl;
    t1 |= lr;
    ll ^= t1;
    rr ^= t3.rotate_left(1);
    (ll, lr, rl, rr)
}

// CAMELLIA_ROUNDSM (crypto/camellia_generic.c:826-840): one round step;
// (xl, xr) is consumed and the updated (yl, yr) returned.
fn camellia_roundsm(xl: u32, xr: u32, kl: u32, kr: u32, mut yl: u32, mut yr: u32) -> (u32, u32) {
    yl ^= kl;
    yr ^= kr;
    let mut ir = SP1110[(xr & 0xff) as usize];
    let mut il = SP1110[((xl >> 24) & 0xff) as usize];
    ir ^= SP0222[((xr >> 24) & 0xff) as usize];
    il ^= SP0222[((xl >> 16) & 0xff) as usize];
    ir ^= SP3033[((xr >> 16) & 0xff) as usize];
    il ^= SP3033[((xl >> 8) & 0xff) as usize];
    ir ^= SP4404[((xr >> 8) & 0xff) as usize];
    il ^= SP4404[(xl & 0xff) as usize];
    ir ^= il;
    yl ^= ir;
    yr ^= il.rotate_right(8) ^ ir;
    (yl, yr)
}

// ROUNDS(i) of camellia_do_encrypt (crypto/camellia_generic.c:852-871):
// six rounds with the subkey pairs i+2 through i+7.
fn rounds_encrypt(subkey: &[u32], io: &mut [u32; 4], i: usize) {
    for j in 0..3 {
        let k = i + 2 * j;
        let t = camellia_roundsm(
            io[0],
            io[1],
            subkey[2 * (k + 2)],
            subkey[2 * (k + 2) + 1],
            io[2],
            io[3],
        );
        io[2] = t.0;
        io[3] = t.1;
        let u = camellia_roundsm(
            io[2],
            io[3],
            subkey[2 * (k + 3)],
            subkey[2 * (k + 3) + 1],
            io[0],
            io[1],
        );
        io[0] = u.0;
        io[1] = u.1;
    }
}

// FLS(i) of camellia_do_encrypt (crypto/camellia_generic.c:872-877): the
// FL/FLinv layer with the subkey pairs i and i+1.
fn fls_encrypt(subkey: &[u32], io: &mut [u32; 4], i: usize) {
    let t = camellia_fls(
        io[0],
        io[1],
        io[2],
        io[3],
        subkey[2 * i],
        subkey[2 * i + 1],
        subkey[2 * (i + 1)],
        subkey[2 * (i + 1) + 1],
    );
    io[0] = t.0;
    io[1] = t.1;
    io[2] = t.2;
    io[3] = t.3;
}

// max = 24: 128bit encrypt, max = 32: 256bit encrypt
// camellia_do_encrypt (crypto/camellia_generic.c:843-896).
fn camellia_do_encrypt(subkey: &[u32], io: &mut [u32; 4], max: usize) {
    // pre whitening but absorb kw2 (SUBKEY_L(0), SUBKEY_R(0))
    io[0] ^= subkey[0];
    io[1] ^= subkey[1];

    rounds_encrypt(subkey, io, 0);
    fls_encrypt(subkey, io, 8);
    rounds_encrypt(subkey, io, 8);
    fls_encrypt(subkey, io, 16);
    rounds_encrypt(subkey, io, 16);
    if max == 32 {
        fls_encrypt(subkey, io, 24);
        rounds_encrypt(subkey, io, 24);
    }

    // post whitening but kw4 (SUBKEY_L(max), SUBKEY_R(max))
    io[2] ^= subkey[2 * max];
    io[3] ^= subkey[2 * max + 1];
    // NB: io[0],[1] should be swapped with [2],[3] by caller!
}

// ROUNDS(i) of camellia_do_decrypt (crypto/camellia_generic.c:907-926):
// six rounds with the subkey pairs i+7 down to i+2.
fn rounds_decrypt(subkey: &[u32], io: &mut [u32; 4], i: usize) {
    for p in [7usize, 5, 3] {
        let t = camellia_roundsm(
            io[0],
            io[1],
            subkey[2 * (i + p)],
            subkey[2 * (i + p) + 1],
            io[2],
            io[3],
        );
        io[2] = t.0;
        io[3] = t.1;
        let u = camellia_roundsm(
            io[2],
            io[3],
            subkey[2 * (i + p - 1)],
            subkey[2 * (i + p - 1) + 1],
            io[0],
            io[1],
        );
        io[0] = u.0;
        io[1] = u.1;
    }
}

// FLS(i) of camellia_do_decrypt (crypto/camellia_generic.c:927-932): the
// FL/FLinv layer with the subkey pairs i+1 and i, the key order reversed
// against encryption.
fn fls_decrypt(subkey: &[u32], io: &mut [u32; 4], i: usize) {
    let t = camellia_fls(
        io[0],
        io[1],
        io[2],
        io[3],
        subkey[2 * (i + 1)],
        subkey[2 * (i + 1) + 1],
        subkey[2 * i],
        subkey[2 * i + 1],
    );
    io[0] = t.0;
    io[1] = t.1;
    io[2] = t.2;
    io[3] = t.3;
}

// camellia_do_decrypt (crypto/camellia_generic.c:898-951).
fn camellia_do_decrypt(subkey: &[u32], io: &mut [u32; 4], max: usize) {
    // pre whitening but absorb kw2 (SUBKEY_L(max), SUBKEY_R(max))
    io[0] ^= subkey[2 * max];
    io[1] ^= subkey[2 * max + 1];

    if max == 32 {
        rounds_decrypt(subkey, io, 24);
        fls_decrypt(subkey, io, 24);
    }
    rounds_decrypt(subkey, io, 16);
    fls_decrypt(subkey, io, 16);
    rounds_decrypt(subkey, io, 8);
    fls_decrypt(subkey, io, 8);
    rounds_decrypt(subkey, io, 0);

    // post whitening but kw4 (SUBKEY_L(0), SUBKEY_R(0))
    io[2] ^= subkey[0];
    io[3] ^= subkey[1];
    // NB: 0,1 should be swapped with 2,3 by caller!
}

unsafe extern "C" fn camellia_set_key(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // camellia_set_key (crypto/camellia_generic.c:960-984): accepts 16, 24
    // or 32 byte keys and fills the tfm ctx. The crypto core rejects key_len
    // outside cia_min/max_keysize (crypto/cipher.c:48), but the C callback
    // checks explicitly, so mirror it.
    if key_len != 16 && key_len != 24 && key_len != 32 {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns a ctx area of cra_ctxsize bytes (here
    // size_of::<CamelliaCtx>()), the CamelliaCtx layout.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<CamelliaCtx>();
    // SAFETY: in_key holds key_len readable bytes (the crypto core gates
    // key_len by cia_min/max_keysize); ctx is only read back after a
    // completed set_key, which finishes before any encrypt/decrypt is
    // dispatched.
    unsafe {
        let key = core::slice::from_raw_parts(in_key, key_len as usize);
        let ctx = &mut *ctx;
        ctx.key_length = key_len as c_int;
        match key_len {
            16 => camellia_setup128(key, &mut ctx.key_table),
            24 => camellia_setup192(key, &mut ctx.key_table),
            _ => camellia_setup256(key, &mut ctx.key_table),
        }
    }
    0
}

unsafe extern "C" fn camellia_encrypt(
    tfm: *mut bindings::crypto_tfm,
    out: *mut u8,
    in_: *const u8,
) {
    // camellia_encrypt (crypto/camellia_generic.c:986-1010).
    // SAFETY: tfm owns a ctx area of cra_ctxsize bytes; setkey has finished
    // before the core dispatches any encrypt, so key_length and key_table
    // are initialized and only read here.
    let ctx = unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<CamelliaCtx>() };
    let max = if ctx.key_length == 16 { 24 } else { 32 };

    let mut tmp = [0u32; 4];
    // SAFETY: in_ holds BLOCK_SIZE readable bytes, the crypto core contract
    // for the cipher callbacks (one full block, possibly unaligned).
    unsafe {
        let src = in_.cast::<[u8; 4]>();
        tmp[0] = u32::from_be_bytes(core::ptr::read_unaligned(src));
        tmp[1] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(1)));
        tmp[2] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(2)));
        tmp[3] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(3)));
    }

    camellia_do_encrypt(&ctx.key_table, &mut tmp, max);

    // do_encrypt returns 0,1 swapped with 2,3
    // SAFETY: out holds BLOCK_SIZE writable bytes, the crypto core contract.
    unsafe {
        let dst = out.cast::<[u8; 4]>();
        core::ptr::write_unaligned(dst, tmp[2].to_be_bytes());
        core::ptr::write_unaligned(dst.add(1), tmp[3].to_be_bytes());
        core::ptr::write_unaligned(dst.add(2), tmp[0].to_be_bytes());
        core::ptr::write_unaligned(dst.add(3), tmp[1].to_be_bytes());
    }
}

unsafe extern "C" fn camellia_decrypt(
    tfm: *mut bindings::crypto_tfm,
    out: *mut u8,
    in_: *const u8,
) {
    // camellia_decrypt (crypto/camellia_generic.c:1012-1036).
    // SAFETY: tfm owns a ctx area of cra_ctxsize bytes; setkey has finished
    // before the core dispatches any decrypt, so key_length and key_table
    // are initialized and only read here.
    let ctx = unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<CamelliaCtx>() };
    let max = if ctx.key_length == 16 { 24 } else { 32 };

    let mut tmp = [0u32; 4];
    // SAFETY: in_ holds BLOCK_SIZE readable bytes, the crypto core contract
    // for the cipher callbacks (one full block, possibly unaligned).
    unsafe {
        let src = in_.cast::<[u8; 4]>();
        tmp[0] = u32::from_be_bytes(core::ptr::read_unaligned(src));
        tmp[1] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(1)));
        tmp[2] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(2)));
        tmp[3] = u32::from_be_bytes(core::ptr::read_unaligned(src.add(3)));
    }

    camellia_do_decrypt(&ctx.key_table, &mut tmp, max);

    // do_decrypt returns 0,1 swapped with 2,3
    // SAFETY: out holds BLOCK_SIZE writable bytes, the crypto core contract.
    unsafe {
        let dst = out.cast::<[u8; 4]>();
        core::ptr::write_unaligned(dst, tmp[2].to_be_bytes());
        core::ptr::write_unaligned(dst.add(1), tmp[3].to_be_bytes());
        core::ptr::write_unaligned(dst.add(2), tmp[0].to_be_bytes());
        core::ptr::write_unaligned(dst.add(3), tmp[1].to_be_bytes());
    }
}

struct CamelliaCipher(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for CamelliaCipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is
// the sole unregister path.
unsafe impl Sync for CamelliaCipher {}

impl kernel::Module for CamelliaCipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field the crypto
        // core reads is set below, matching the C initializer
        // (crypto/camellia_generic.c:1038-1055).
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = BLOCK_SIZE;
            (*alg).cra_ctxsize = core::mem::size_of::<CamelliaCtx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            (*alg).cra_u.cipher.cia_min_keysize = MIN_KEY_SIZE;
            (*alg).cra_u.cipher.cia_max_keysize = MAX_KEY_SIZE;
            (*alg).cra_u.cipher.cia_setkey = Some(camellia_set_key);
            (*alg).cra_u.cipher.cia_encrypt = Some(camellia_encrypt);
            (*alg).cra_u.cipher.cia_decrypt = Some(camellia_decrypt);
            bindings::shash_set_name(&mut *alg, c"camellia".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"camellia-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for CamelliaCipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
