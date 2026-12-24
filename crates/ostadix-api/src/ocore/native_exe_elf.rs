//! Deterministic ELF64 serialization for the 'exe' emit kind.
//!
//! The writer produces a static ET_EXEC image with no section headers, no
//! PT_INTERP and no dynamic section: only the ELF header, the program headers
//! and the already laid-out segment contents. The output is a pure function of
//! the input image, so repeated compilation of the same module is
//! byte-deterministic. Architecture-specific encoders plug in through
//! e_machine; the container format is shared by every target.

/// Base virtual address of the first PT_LOAD segment. File offset 0 maps here,
/// so virtual address = ELF_BASE + file offset for every byte in the image.
pub const ELF_BASE: u64 = 0x400000;
/// Page alignment required by the Linux ELF loader.
pub const PAGE_SIZE: u64 = 0x1000;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

const ET_EXEC: u16 = 2;
const PT_LOAD: u32 = 1;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

fn push_u16(buf: &mut [u8], value: u16) {
    buf[..2].copy_from_slice(&value.to_le_bytes());
}

fn push_u32(buf: &mut [u8], value: u32) {
    buf[..4].copy_from_slice(&value.to_le_bytes());
}

fn push_u64(buf: &mut [u8], value: u64) {
    buf[..8].copy_from_slice(&value.to_le_bytes());
}

/// The size of the area at offset 0 that the ELF header and `segments` program
/// headers take.
pub const fn header_size(segments: usize) -> usize {
    EHDR_SIZE + PHDR_SIZE * segments
}

/// Build the complete executable image. content is the full file image with
/// every section already placed at its final file offset; the ELF header and
/// program headers are written into the reserved area at offset 0, so content
/// must hold at least header_size(segments.len()) bytes. align is every
/// segment's p_align.
pub fn write_elf64(
    e_machine: u16,
    align: u64,
    entry: u64,
    segments: &[Segment],
    content: &[u8],
) -> Vec<u8> {
    assert!(
        !segments.is_empty(),
        "an executable needs at least one PT_LOAD segment"
    );
    let header_size = header_size(segments.len());
    assert!(
        content.len() >= header_size,
        "content is smaller than the ELF header area"
    );
    for seg in segments {
        assert!(seg.offset as usize + seg.filesz as usize <= content.len());
        assert!(seg.memsz >= seg.filesz);
        assert_eq!(
            seg.vaddr % align,
            seg.offset % align,
            "vaddr must be congruent to offset modulo the alignment"
        );
    }
    let mut header = vec![0u8; header_size];
    // e_ident
    header[0] = 0x7f;
    header[1] = b'E';
    header[2] = b'L';
    header[3] = b'F';
    header[4] = 2; // ELFCLASS64
    header[5] = 1; // ELFDATA2LSB
    header[6] = 1; // EV_CURRENT
    header[7] = 0; // ELFOSABI_NONE
    push_u16(&mut header[16..], ET_EXEC);
    push_u16(&mut header[18..], e_machine);
    push_u32(&mut header[20..], 1); // e_version
    push_u64(&mut header[24..], entry); // e_entry
    push_u64(&mut header[32..], EHDR_SIZE as u64); // e_phoff
    push_u64(&mut header[40..], 0); // e_shoff: no section headers
    push_u32(&mut header[48..], 0); // e_flags
    push_u16(&mut header[52..], EHDR_SIZE as u16); // e_ehsize
    push_u16(&mut header[54..], PHDR_SIZE as u16); // e_phentsize
    push_u16(&mut header[56..], segments.len() as u16); // e_phnum
    push_u16(&mut header[58..], 64); // e_shentsize (nominal; e_shnum is 0)
    push_u16(&mut header[60..], 0); // e_shnum
    push_u16(&mut header[62..], 0); // e_shstrndx
    for (i, seg) in segments.iter().enumerate() {
        let p = EHDR_SIZE + PHDR_SIZE * i;
        push_u32(&mut header[p..], PT_LOAD); // p_type
        push_u32(&mut header[p + 4..], seg.flags); // p_flags
        push_u64(&mut header[p + 8..], seg.offset); // p_offset
        push_u64(&mut header[p + 16..], seg.vaddr); // p_vaddr
        push_u64(&mut header[p + 24..], seg.vaddr); // p_paddr
        push_u64(&mut header[p + 32..], seg.filesz); // p_filesz
        push_u64(&mut header[p + 40..], seg.memsz); // p_memsz
        push_u64(&mut header[p + 48..], align); // p_align
    }
    let mut image = content.to_vec();
    image[..header_size].copy_from_slice(&header);
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(image: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([image[at], image[at + 1]])
    }

    fn u64_at(image: &[u8], at: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&image[at..at + 8]);
        u64::from_le_bytes(b)
    }

    fn u32_at(image: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([image[at], image[at + 1], image[at + 2], image[at + 3]])
    }

    #[test]
    fn writes_a_minimal_static_exec_header() {
        let content = vec![0u8; 0x100];
        let segments = vec![Segment {
            offset: 0,
            vaddr: ELF_BASE,
            filesz: 0x100,
            memsz: 0x100,
            flags: PF_R | PF_X,
        }];
        let image = write_elf64(EM_X86_64, PAGE_SIZE, ELF_BASE + 0x78, &segments, &content);
        assert_eq!(image.len(), 0x100);
        assert_eq!(&image[0..4], &[0x7f, b'E', b'L', b'F']);
        assert_eq!(image[4], 2);
        assert_eq!(image[5], 1);
        assert_eq!(u16_at(&image, 16), ET_EXEC);
        assert_eq!(u16_at(&image, 18), EM_X86_64);
        assert_eq!(u64_at(&image, 24), ELF_BASE + 0x78);
        assert_eq!(u64_at(&image, 32), 64);
        assert_eq!(u64_at(&image, 40), 0);
        assert_eq!(u16_at(&image, 52), 64);
        assert_eq!(u16_at(&image, 54), 56);
        assert_eq!(u16_at(&image, 56), 1);
        assert_eq!(u16_at(&image, 60), 0);
        assert_eq!(u32_at(&image, 64), PT_LOAD);
        assert_eq!(u32_at(&image, 68), PF_R | PF_X);
        assert_eq!(u64_at(&image, 72), 0);
        assert_eq!(u64_at(&image, 80), ELF_BASE);
        assert_eq!(u64_at(&image, 96), 0x100);
        assert_eq!(u64_at(&image, 104), 0x100);
        assert_eq!(u64_at(&image, 112), PAGE_SIZE);
    }

    #[test]
    fn is_deterministic_for_the_same_input() {
        let content = vec![0xabu8; 0x2000];
        let segments = vec![
            Segment {
                offset: 0,
                vaddr: ELF_BASE,
                filesz: 0x120,
                memsz: 0x120,
                flags: PF_R | PF_X,
            },
            Segment {
                offset: 0x1000,
                vaddr: ELF_BASE + 0x1000,
                filesz: 0xe0,
                memsz: 0xe0,
                flags: PF_R | PF_W,
            },
        ];
        let a = write_elf64(EM_AARCH64, PAGE_SIZE, ELF_BASE + 0x78, &segments, &content);
        let b = write_elf64(EM_AARCH64, PAGE_SIZE, ELF_BASE + 0x78, &segments, &content);
        assert_eq!(a, b);
        assert_eq!(u16_at(&a, 56), 2);
    }
}
