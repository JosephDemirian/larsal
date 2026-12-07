//! Sensitive Checker 2's wipe probe (see c2_wipe/body.rs) with
//! larsal-platform's `Zeroing` allocator, which larsal-ffi installs in the
//! Mac app (LD-193): every freed block is zero, so once the clients are
//! dropped no form of any request secret may be found. One test only: the
//! search reads all of this process's memory.

use larsal_platform::memory::Zeroing;

#[global_allocator]
static ALLOC: Zeroing<std::alloc::System> = Zeroing(std::alloc::System);

const ZEROING: bool = true;

include!("c2_wipe/body.rs");
