// Appended to the shared core by olangc for wasm32. All arrays belong to
// one non-reentrant, import-free module. A fresh instance handles one trace.
static mut INPUT: [[u32; 3]; MAX_EVENTS] = [[0; 3]; MAX_EVENTS];
static mut OUTPUT: [[u32; 3]; MAX_PAGES] = [[0; 3]; MAX_PAGES];
static mut STATE: [u32; MAX_PAGES] = [0; MAX_PAGES];
static mut ORDER: [u32; MAX_EVENTS] = [0; MAX_EVENTS];
#[panic_handler]
fn abort(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}
#[no_mangle]
pub extern "C" fn inputs() -> *mut [u32; 3] {
    core::ptr::addr_of_mut!(INPUT).cast()
}
#[no_mangle]
pub extern "C" fn outputs() -> *const [u32; 3] {
    core::ptr::addr_of!(OUTPUT).cast()
}
#[no_mangle]
pub extern "C" fn token_count() -> u32 {
    GENERATION
}
#[no_mangle]
pub extern "C" fn file_size() -> u32 {
    FILE_BYTES
}
#[no_mangle]
pub extern "C" fn lower(page: u32, count: u32) -> i32 {
    if count as usize > MAX_EVENTS {
        return -1;
    }
    // SAFETY: disjoint static arrays in single-threaded wasm without
    // imports, callbacks or recursive entry. No references escape the call.
    unsafe {
        let src = &*core::ptr::addr_of!(INPUT);
        let dst = &mut *core::ptr::addr_of_mut!(OUTPUT);
        let state = &mut *core::ptr::addr_of_mut!(STATE);
        let order = &mut *core::ptr::addr_of_mut!(ORDER);
        derive(FILE_BYTES, page, &src[..count as usize], state, order, dst).map_or(-1, |n| n as i32)
    }
}
