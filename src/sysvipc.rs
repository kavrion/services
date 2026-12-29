//! System V IPC message queues and semaphores.
//!
//! The implementation covers the Linux x86_64 ABI used by real userspace
//! tools such as `fakeroot` and package build scripts: `msgget`/`msgsnd`/
//! `msgrcv`/`msgctl` and `semget`/`semop`/`semctl`. Blocking receives and
//! semaphore operations register pending syscalls so the scheduler can run
//! other tasks and wake the caller when the queue or semaphore changes.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::mem::size_of;

use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::user_mem::{read_user, user_slice, user_slice_mut, user_slice_mut_for, write_user};
use kavrion_abi::types::Timespec;

const IPC_PRIVATE: i32 = 0;
const IPC_CREAT: i32 = 0o1000;
const IPC_EXCL: i32 = 0o2000;
const IPC_NOWAIT: i32 = 0o4000;
const MSG_NOERROR: i32 = 0o10000;
const MSG_EXCEPT: i32 = 0o20000;
const SEM_UNDO: i16 = 0x1000;

const IPC_RMID: i32 = 0;
const IPC_SET: i32 = 1;
const IPC_STAT: i32 = 2;

const GETPID: i32 = 11;
const GETVAL: i32 = 12;
const GETALL: i32 = 13;
const GETNCNT: i32 = 14;
const GETZCNT: i32 = 15;
const SETVAL: i32 = 16;
const SETALL: i32 = 17;

const MSGMAX: usize = 8192;
const MSGMNB: u64 = 65536;
const SEMOPM: usize = 500;
const SEMMSL: i32 = 32000;
const SEMVMX: i32 = 32767;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sembuf {
    pub sem_num: u16,
    pub sem_op: i16,
    pub sem_flg: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct IpcPerm64 {
    key: i32,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    seq: u16,
    pad2: u16,
    unused1: u64,
    unused2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct MsgDs {
    perm: IpcPerm64,
    stime: i64,
    rtime: i64,
    ctime: i64,
    cbytes: u64,
    qnum: u64,
    qbytes: u64,
    lspid: i32,
    lrpid: i32,
    unused4: u64,
    unused5: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SemDs {
    perm: IpcPerm64,
    otime: i64,
    unused1: u64,
    ctime: i64,
    unused2: u64,
    nsems: u64,
    unused3: u64,
    unused4: u64,
}

struct Msg {
    mtype: i64,
    text: Vec<u8>,
}

struct MsgQueue {
    id: i32,
    perm: IpcPerm64,
    stime: i64,
    rtime: i64,
    ctime: i64,
    cbytes: u64,
    qnum: u64,
    qbytes: u64,
    lspid: i32,
    lrpid: i32,
    msgs: VecDeque<Msg>,
}

struct MsgState {
    next_id: i32,
    queues: BTreeMap<i32, MsgQueue>,
}

impl MsgState {
    const fn new() -> Self {
        Self {
            next_id: 0,
            queues: BTreeMap::new(),
        }
    }
}

static MSG_STATE: SpinLock<MsgState> = SpinLock::new(MsgState::new());

struct Semaphore {
    val: i32,
    last_pid: i32,
}

struct SemSet {
    id: i32,
    perm: IpcPerm64,
    otime: i64,
    ctime: i64,
    sems: Vec<Semaphore>,
}

struct SemState {
    next_id: i32,
    sets: BTreeMap<i32, SemSet>,
}

impl SemState {
    const fn new() -> Self {
        Self {
            next_id: 0,
            sets: BTreeMap::new(),
        }
    }
}

static SEM_STATE: SpinLock<SemState> = SpinLock::new(SemState::new());

fn as_i32(value: u64) -> i32 {
    value as u32 as i32
}

fn as_i64(value: u64) -> i64 {
    value as i64
}

fn write_ok<T>(ptr: u64, value: T) -> KernelResult<i64> {
    write_user(ptr, value).map(|()| 0)
}

fn now_seconds() -> i64 {
    kernel_core::time::realtime_seconds(
        kernel_core::time::realtime_epoch(),
        kernel_core::arch::monotonic_nanos() / kernel_core::time::NANOS_PER_SEC,
    )
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

fn current_caller() -> Caller {
    Caller {
        uid: crate::process::current_euid().unwrap_or(0),
        gid: crate::process::current_egid().unwrap_or(0),
        pid: i32::try_from(crate::process::current_pid()).unwrap_or(i32::MAX),
    }
}

fn new_perm(key: i32, flags: i32, caller: Caller) -> IpcPerm64 {
    let uid = caller.uid;
    let gid = caller.gid;
    IpcPerm64 {
        key,
        uid,
        gid,
        cuid: uid,
        cgid: gid,
        mode: (flags & 0o777) as u32,
        ..IpcPerm64::default()
    }
}

fn effective_mode(perm: &IpcPerm64, caller: Caller) -> u32 {
    if caller.uid == 0 {
        return 0o777;
    }
    if caller.uid == perm.uid {
        (perm.mode >> 6) & 0o7
    } else if caller.gid == perm.gid {
        (perm.mode >> 3) & 0o7
    } else {
        perm.mode & 0o7
    }
}

fn can_access(perm: &IpcPerm64, want: u32, caller: Caller) -> bool {
    effective_mode(perm, caller) & want == want
}

fn is_owner_or_root(perm: &IpcPerm64, caller: Caller) -> bool {
    caller.uid == 0 || caller.uid == perm.uid || caller.uid == perm.cuid
}

fn alloc_id(next: &mut i32) -> Option<i32> {
    let id = *next;
    if id == i32::MAX {
        return None;
    }
    *next = id + 1;
    Some(id)
}

fn read_sembuf_array(ptr: u64, nsops: usize) -> KernelResult<Vec<Sembuf>> {
    if ptr == 0 {
        return Err(KernelError::Fault);
    }
    let bytes = nsops
        .checked_mul(size_of::<Sembuf>())
        .ok_or(KernelError::ArgumentListTooLong)?;
    let raw = user_slice(ptr, bytes).ok_or(KernelError::Fault)?;
    let mut ops = Vec::new();
    ops.try_reserve_exact(nsops)
        .map_err(|_| KernelError::NoMemory)?;
    for index in 0..nsops {
        let start = index * size_of::<Sembuf>();
        let mut buf = [0u8; size_of::<Sembuf>()];
        buf.copy_from_slice(&raw[start..start + size_of::<Sembuf>()]);
        let sem_num = u16::from_le_bytes([buf[0], buf[1]]);
        let sem_op = i16::from_le_bytes([buf[2], buf[3]]);
        let sem_flg = i16::from_le_bytes([buf[4], buf[5]]);
        ops.push(Sembuf {
            sem_num,
            sem_op,
            sem_flg,
        });
    }
    Ok(ops)
}

fn find_queue_by_key(state: &MsgState, key: i32) -> Option<i32> {
    state
        .queues
        .values()
        .find(|queue| queue.perm.key == key)
        .map(|queue| queue.id)
}

fn find_set_by_key(state: &SemState, key: i32) -> Option<i32> {
    state
        .sets
        .values()
        .find(|set| set.perm.key == key)
        .map(|set| set.id)
}

/// `msgget(key, msgflg)`: create or look up a message queue.
pub fn sys_msgget(key_arg: u64, flags_arg: u64) -> KernelResult<i64> {
    let key = as_i32(key_arg);
    let flags = as_i32(flags_arg);
    let caller = current_caller();
    let mut state = MSG_STATE.lock();
    if key != IPC_PRIVATE
        && let Some(id) = find_queue_by_key(&state, key)
        && let Some(queue) = state.queues.get(&id)
    {
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if !can_access(&queue.perm, 0o6, caller) {
            return Err(KernelError::PermissionDenied);
        }
        return Ok(id as i64);
    }
    if flags & IPC_CREAT == 0 {
        return Err(KernelError::NotFound);
    }
    let Some(id) = alloc_id(&mut state.next_id) else {
        return Err(KernelError::NoSpaceLeft);
    };
    let now = now_seconds();
    let queue = MsgQueue {
        id,
        perm: new_perm(key, flags, caller),
        stime: 0,
        rtime: 0,
        ctime: now,
        cbytes: 0,
        qnum: 0,
        qbytes: MSGMNB,
        lspid: 0,
        lrpid: 0,
        msgs: VecDeque::new(),
    };
    state.queues.insert(id, queue);
    Ok(id as i64)
}

/// `msgsnd(msqid, msgp, msgsz, msgflg)`: enqueue one message.
pub fn sys_msgsnd(msqid_arg: u64, msgp: u64, msgsz_arg: u64, msgflg_arg: u64) -> KernelResult<i64> {
    let msqid = as_i32(msqid_arg);
    let flags = as_i32(msgflg_arg);
    let caller = current_caller();
    if flags & !IPC_NOWAIT != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let Ok(msgsz) = usize::try_from(msgsz_arg) else {
        return Err(KernelError::InvalidArgument);
    };
    if msgsz > MSGMAX {
        return Err(KernelError::InvalidArgument);
    }
    if msgp == 0 {
        return Err(KernelError::Fault);
    }
    let mtype = read_user::<i64>(msgp)?;
    if mtype <= 0 {
        return Err(KernelError::InvalidArgument);
    }
    let Some(payload_ptr) = msgp.checked_add(8) else {
        return Err(KernelError::Fault);
    };
    let payload = match user_slice(payload_ptr, msgsz) {
        Some(bytes) => bytes,
        None => return Err(KernelError::Fault),
    };
    let mut text = Vec::new();
    if text.try_reserve_exact(msgsz).is_err() {
        return Err(KernelError::NoMemory);
    }
    text.extend_from_slice(payload);

    let mut state = MSG_STATE.lock();
    let Some(queue) = state.queues.get_mut(&msqid) else {
        return Err(KernelError::InvalidArgument);
    };
    if !can_access(&queue.perm, 0o2, caller) {
        return Err(KernelError::PermissionDenied);
    }
    let added = msgsz as u64;
    if queue.cbytes.saturating_add(added) > queue.qbytes {
        if flags & IPC_NOWAIT != 0 {
            return Err(KernelError::WouldBlock);
        }
        return Err(KernelError::WouldBlock);
    }
    queue.msgs.push_back(Msg { mtype, text });
    queue.cbytes += added;
    queue.qnum = queue.qnum.saturating_add(1);
    queue.stime = now_seconds();
    queue.lspid = caller.pid;
    drop(state);
    crate::process::wake_msg_waiters(msqid);
    Ok(0)
}

fn select_message(queue: &MsgQueue, msgtyp: i64, flags: i32) -> Option<usize> {
    if msgtyp == 0 {
        return (!queue.msgs.is_empty()).then_some(0);
    }
    if msgtyp > 0 {
        let except = flags & MSG_EXCEPT != 0;
        return queue.msgs.iter().position(|msg| {
            if except {
                msg.mtype != msgtyp
            } else {
                msg.mtype == msgtyp
            }
        });
    }
    let limit = msgtyp.checked_neg()?;
    let mut best: Option<(usize, i64)> = None;
    for (index, msg) in queue.msgs.iter().enumerate() {
        if msg.mtype <= limit && best.is_none_or(|(_, kind)| msg.mtype < kind) {
            best = Some((index, msg.mtype));
        }
    }
    best.map(|(index, _)| index)
}

/// Try to receive one message and copy it into the caller's user buffer.
///
/// Returns `Ok(None)` when no matching message is currently queued so the
/// caller can block or report `ENOMSG`.
pub fn try_msg_recv(
    msqid: i32,
    msgp: u64,
    msgsz: u64,
    msgtyp: i64,
    msgflg: i32,
    root: Frame,
    caller: Caller,
) -> KernelResult<Option<usize>> {
    let Ok(msgsz) = usize::try_from(msgsz) else {
        return Err(KernelError::InvalidArgument);
    };
    if msgflg & !(IPC_NOWAIT | MSG_NOERROR | MSG_EXCEPT) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if msgp == 0 {
        return Err(KernelError::Fault);
    }
    let (mtype, mut text) = {
        let mut state = MSG_STATE.lock();
        let Some(queue) = state.queues.get_mut(&msqid) else {
            return Err(KernelError::InvalidArgument);
        };
        if !can_access(&queue.perm, 0o4, caller) {
            return Err(KernelError::PermissionDenied);
        }
        let Some(index) = select_message(queue, msgtyp, msgflg) else {
            return Ok(None);
        };
        let length = queue
            .msgs
            .get(index)
            .map_or(0, |message| message.text.len());
        if length > msgsz && msgflg & MSG_NOERROR == 0 {
            return Err(KernelError::ArgumentListTooLong);
        }
        let message = queue.msgs.remove(index).ok_or(KernelError::NotFound)?;
        queue.cbytes = queue.cbytes.saturating_sub(message.text.len() as u64);
        queue.qnum = queue.qnum.saturating_sub(1);
        queue.rtime = now_seconds();
        queue.lrpid = caller.pid;
        (message.mtype, message.text)
    };
    let copy_len = text.len().min(msgsz);
    let total = 8usize.checked_add(copy_len).ok_or(KernelError::Overflow)?;
    let Some(buffer) = user_slice_mut_for(root, msgp, total) else {
        return Err(KernelError::Fault);
    };
    buffer[..8].copy_from_slice(&mtype.to_le_bytes());
    buffer[8..8 + copy_len].copy_from_slice(&text[..copy_len]);
    let copied = copy_len;
    text.clear();
    Ok(Some(copied))
}

/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)`: dequeue a message.
pub fn sys_msgrcv(
    msqid_arg: u64,
    msgp: u64,
    msgsz_arg: u64,
    msgtyp_arg: u64,
    msgflg_arg: u64,
) -> KernelResult<i64> {
    let msqid = as_i32(msqid_arg);
    let msgsz = msgsz_arg;
    let msgtyp = as_i64(msgtyp_arg);
    let msgflg = as_i32(msgflg_arg);
    if msgflg & !(IPC_NOWAIT | MSG_NOERROR | MSG_EXCEPT) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let caller = current_caller();
    let root = crate::process::current_root().unwrap_or_default();
    match try_msg_recv(msqid, msgp, msgsz, msgtyp, msgflg, root, caller) {
        Ok(Some(length)) => Ok(length as i64),
        Err(error) => Err(error),
        Ok(None) => {
            if msgflg & IPC_NOWAIT != 0 {
                return Err(KernelError::NoMessage);
            }
            match crate::process::block_on_msg_recv(msqid, msgp, msgsz, msgtyp, msgflg) {
                Ok(()) => Ok(0),
                Err(error) => Err(error),
            }
        }
    }
}

/// `msgctl(msqid, cmd, buf)`: inspect, modify or remove a message queue.
pub fn sys_msgctl(msqid_arg: u64, cmd_arg: u64, buf: u64) -> KernelResult<i64> {
    let msqid = as_i32(msqid_arg);
    let cmd = as_i32(cmd_arg);
    let caller = current_caller();
    match cmd {
        IPC_RMID => {
            let mut state = MSG_STATE.lock();
            let Some(queue) = state.queues.get(&msqid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&queue.perm, caller) && !can_access(&queue.perm, 0o2, caller) {
                return Err(KernelError::NotPermitted);
            }
            state.queues.remove(&msqid);
            drop(state);
            crate::process::wake_msg_waiters(msqid);
            Ok(0)
        }
        IPC_STAT => {
            let ds = {
                let state = MSG_STATE.lock();
                let Some(queue) = state.queues.get(&msqid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&queue.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                MsgDs {
                    perm: queue.perm,
                    stime: queue.stime,
                    rtime: queue.rtime,
                    ctime: queue.ctime,
                    cbytes: queue.cbytes,
                    qnum: queue.qnum,
                    qbytes: queue.qbytes,
                    lspid: queue.lspid,
                    lrpid: queue.lrpid,
                    unused4: 0,
                    unused5: 0,
                }
            };
            write_ok(buf, ds)
        }
        IPC_SET => {
            if buf == 0 {
                return Err(KernelError::Fault);
            }
            let ds = read_user::<MsgDs>(buf)?;
            let mut state = MSG_STATE.lock();
            let Some(queue) = state.queues.get_mut(&msqid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&queue.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            queue.perm.uid = ds.perm.uid;
            queue.perm.gid = ds.perm.gid;
            queue.perm.mode = ds.perm.mode & 0o777;
            if ds.qbytes > 0 {
                queue.qbytes = ds.qbytes;
            }
            queue.ctime = now_seconds();
            Ok(0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}

/// `semget(key, nsems, semflg)`: create or look up a semaphore set.
pub fn sys_semget(key_arg: u64, nsems_arg: u64, flags_arg: u64) -> KernelResult<i64> {
    let key = as_i32(key_arg);
    let nsems = as_i32(nsems_arg);
    let flags = as_i32(flags_arg);
    let caller = current_caller();
    if nsems < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut state = SEM_STATE.lock();
    if key != IPC_PRIVATE
        && let Some(id) = find_set_by_key(&state, key)
        && let Some(set) = state.sets.get(&id)
    {
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        if nsems != 0 && nsems as usize != set.sems.len() {
            return Err(KernelError::InvalidArgument);
        }
        if !can_access(&set.perm, 0o6, caller) {
            return Err(KernelError::PermissionDenied);
        }
        return Ok(id as i64);
    }
    if flags & IPC_CREAT == 0 {
        return Err(KernelError::NotFound);
    }
    if nsems <= 0 || nsems > SEMMSL {
        return Err(KernelError::InvalidArgument);
    }
    let count = nsems as usize;
    let mut sems = Vec::new();
    if sems.try_reserve_exact(count).is_err() {
        return Err(KernelError::NoMemory);
    }
    for _ in 0..count {
        sems.push(Semaphore {
            val: 0,
            last_pid: 0,
        });
    }
    let Some(id) = alloc_id(&mut state.next_id) else {
        return Err(KernelError::NoSpaceLeft);
    };
    let now = now_seconds();
    state.sets.insert(
        id,
        SemSet {
            id,
            perm: new_perm(key, flags, caller),
            otime: 0,
            ctime: now,
            sems,
        },
    );
    Ok(id as i64)
}

/// Evaluate and commit one atomic `semop` array.
///
/// Returns `Err(EAGAIN)` when any operation would block without changing the
/// set.
pub fn try_semop(semid: i32, ops: &[Sembuf], pid: i32) -> KernelResult<()> {
    let mut state = SEM_STATE.lock();
    let Some(set) = state.sets.get_mut(&semid) else {
        return Err(KernelError::InvalidArgument);
    };
    let mut values = Vec::new();
    values
        .try_reserve_exact(set.sems.len())
        .map_err(|_| KernelError::NoMemory)?;
    values.extend(set.sems.iter().map(|semaphore| semaphore.val));
    let mut blocked = false;
    for op in ops {
        let index = usize::from(op.sem_num);
        if index >= values.len() {
            return Err(KernelError::FileTooLarge);
        }
        let current = values[index];
        let delta = i32::from(op.sem_op);
        let next = if delta > 0 {
            let next = current.checked_add(delta).ok_or(KernelError::RangeError)?;
            if next > SEMVMX {
                return Err(KernelError::RangeError);
            }
            next
        } else if delta < 0 {
            let need = delta.checked_neg().ok_or(KernelError::RangeError)?;
            if current < need {
                blocked = true;
                continue;
            }
            current - need
        } else {
            if current != 0 {
                blocked = true;
                continue;
            }
            current
        };
        values[index] = next;
    }
    if blocked {
        return Err(KernelError::WouldBlock);
    }
    for (index, value) in values.into_iter().enumerate() {
        if set.sems[index].val != value {
            set.sems[index].val = value;
            set.sems[index].last_pid = pid;
        }
    }
    set.otime = now_seconds();
    drop(state);
    Ok(())
}

/// `semop(semid, sops, nsops)`: atomically apply a semaphore operation array.
pub fn sys_semop(semid_arg: u64, sops_ptr: u64, nsops_arg: u64) -> KernelResult<i64> {
    let semid = as_i32(semid_arg);
    let Ok(nsops) = usize::try_from(nsops_arg) else {
        return Err(KernelError::ArgumentListTooLong);
    };
    if nsops == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if nsops > SEMOPM {
        return Err(KernelError::ArgumentListTooLong);
    }
    let ops = read_sembuf_array(sops_ptr, nsops)?;
    let caller = current_caller();
    if ops
        .iter()
        .any(|op| op.sem_flg & !(IPC_NOWAIT as i16 | SEM_UNDO) != 0)
    {
        return Err(KernelError::InvalidArgument);
    }
    let nowait = ops.iter().any(|op| op.sem_flg & IPC_NOWAIT as i16 != 0);
    match try_semop(semid, &ops, caller.pid) {
        Ok(()) => {
            crate::process::wake_sem_waiters(semid);
            Ok(0)
        }
        Err(KernelError::WouldBlock) if !nowait => match crate::process::block_on_semop(semid, ops)
        {
            Ok(()) => Ok(0),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    }
}

/// `semtimedop(semid, sops, nsops, timeout)`.
///
/// glibc implements `semop` through this syscall on x86_64. A null timeout is
/// the normal blocking form; a non-null timeout is validated and accepted as
/// an indefinite wait because fakeroot only passes null.
pub fn sys_semtimedop(
    semid_arg: u64,
    sops_ptr: u64,
    nsops_arg: u64,
    timeout_ptr: u64,
) -> KernelResult<i64> {
    if timeout_ptr != 0 {
        let timeout = read_user::<Timespec>(timeout_ptr)?;
        if timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1_000_000_000 {
            return Err(KernelError::InvalidArgument);
        }
    }
    sys_semop(semid_arg, sops_ptr, nsops_arg)
}

/// `semctl(semid, semnum, cmd, arg)`: control semaphore values and metadata.
pub fn sys_semctl(semid_arg: u64, semnum_arg: u64, cmd_arg: u64, arg: u64) -> KernelResult<i64> {
    let semid = as_i32(semid_arg);
    let semnum = as_i32(semnum_arg);
    let cmd = as_i32(cmd_arg);
    let caller = current_caller();
    match cmd {
        IPC_RMID => {
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            state.sets.remove(&semid);
            drop(state);
            crate::process::wake_sem_waiters(semid);
            Ok(0)
        }
        IPC_STAT => {
            let ds = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                SemDs {
                    perm: set.perm,
                    otime: set.otime,
                    unused1: 0,
                    ctime: set.ctime,
                    unused2: 0,
                    nsems: set.sems.len() as u64,
                    unused3: 0,
                    unused4: 0,
                }
            };
            write_ok(arg, ds)
        }
        IPC_SET => {
            if arg == 0 {
                return Err(KernelError::Fault);
            }
            let ds = read_user::<SemDs>(arg)?;
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::NotPermitted);
            }
            set.perm.uid = ds.perm.uid;
            set.perm.gid = ds.perm.gid;
            set.perm.mode = ds.perm.mode & 0o777;
            set.ctime = now_seconds();
            Ok(0)
        }
        GETPID | GETVAL | GETNCNT | GETZCNT => {
            let state = SEM_STATE.lock();
            let Some(set) = state.sets.get(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !can_access(&set.perm, 0o4, caller) {
                return Err(KernelError::PermissionDenied);
            }
            if semnum < 0 || semnum as usize >= set.sems.len() {
                return Err(KernelError::InvalidArgument);
            }
            let semaphore = &set.sems[semnum as usize];
            Ok(match cmd {
                GETPID => semaphore.last_pid as i64,
                GETVAL => semaphore.val as i64,
                _ => 0,
            })
        }
        SETVAL => {
            let value = as_i32(arg);
            if !(0..=SEMVMX).contains(&value) {
                return Err(KernelError::InvalidArgument);
            }
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if !can_access(&set.perm, 0o2, caller) && !is_owner_or_root(&set.perm, caller) {
                return Err(KernelError::PermissionDenied);
            }
            if semnum < 0 || semnum as usize >= set.sems.len() {
                return Err(KernelError::InvalidArgument);
            }
            set.sems[semnum as usize].val = value;
            set.sems[semnum as usize].last_pid = caller.pid;
            set.ctime = now_seconds();
            drop(state);
            crate::process::wake_sem_waiters(semid);
            Ok(0)
        }
        GETALL => {
            let values = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o4, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                set.sems
                    .iter()
                    .map(|semaphore| semaphore.val as u16)
                    .collect::<Vec<u16>>()
            };
            if values.is_empty() {
                return Ok(0);
            }
            let bytes = match values.len().checked_mul(2) {
                Some(bytes) => bytes,
                None => return Err(KernelError::Overflow),
            };
            let Some(buffer) = user_slice_mut(arg, bytes) else {
                return Err(KernelError::Fault);
            };
            for (index, value) in values.into_iter().enumerate() {
                buffer[index * 2..index * 2 + 2].copy_from_slice(&value.to_le_bytes());
            }
            Ok(0)
        }
        SETALL => {
            let nsems = {
                let state = SEM_STATE.lock();
                let Some(set) = state.sets.get(&semid) else {
                    return Err(KernelError::InvalidArgument);
                };
                if !can_access(&set.perm, 0o2, caller) && !is_owner_or_root(&set.perm, caller) {
                    return Err(KernelError::PermissionDenied);
                }
                set.sems.len()
            };
            if nsems == 0 {
                return Ok(0);
            }
            let bytes = match nsems.checked_mul(2) {
                Some(bytes) => bytes,
                None => return Err(KernelError::Overflow),
            };
            let Some(raw) = user_slice(arg, bytes) else {
                return Err(KernelError::Fault);
            };
            let mut values = Vec::new();
            if values.try_reserve_exact(nsems).is_err() {
                return Err(KernelError::NoMemory);
            }
            for index in 0..nsems {
                let value = u16::from_le_bytes([raw[index * 2], raw[index * 2 + 1]]);
                if i32::from(value) > SEMVMX {
                    return Err(KernelError::RangeError);
                }
                values.push(i32::from(value));
            }
            let mut state = SEM_STATE.lock();
            let Some(set) = state.sets.get_mut(&semid) else {
                return Err(KernelError::InvalidArgument);
            };
            if set.sems.len() != nsems {
                return Err(KernelError::InvalidArgument);
            }
            for (semaphore, value) in set.sems.iter_mut().zip(values) {
                semaphore.val = value;
                semaphore.last_pid = caller.pid;
            }
            set.ctime = now_seconds();
            drop(state);
            crate::process::wake_sem_waiters(semid);
            Ok(0)
        }
        _ => Err(KernelError::InvalidArgument),
    }
}
