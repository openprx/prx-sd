// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 object sets in the kernel (batch B0-L3), included by
// selfprot.bpf.c: the tier 1 refusals of design 3.2 to 3.5 for governed
// processes, by precedence A1 > A6 > A5 > A2 > A3 (1.7). The rules mirror
// `set_refusal` in prx-sd-trust `decide.rs`; `selfprot.rs` holds the Rust
// copy (`set_rule`), checked against `decide` row by row.
//
// Membership of an object (positive or negative dentry) is
//   protected_inode[key(object)]                       (members, by object: M4)
// | protected_dir[key(a)].subtree for the object and every ancestor a, up to
//   SETS_WALK levels                                  (`a/**` directories)
// | set_names entries at depth 0 to 2 below an anchor directory, with the
//   intermediate components matched exactly or as `*` (names not created yet:
//   a directory created later under a set name is covered from its first
//   instant; deviation from the design's insert at fexit/vfs_mkdir, which
//   could race)
// minus the exclusions (NM_NOT entries) found on the way. The object's own
// protected_dir flags add HOLDING and ANCHOR_ANCESTOR.
//
// A name longer than SNAME_MAX - 1 bytes matches no exact entry; its prefix
// and suffix hashes use its first and last bytes, and `*` matches it.
//
// Tier 2 has no refusal here: group B answers the opens (D-A2a, D-A3r).

#ifndef PRXSD_SETS_BPF_H
#define PRXSD_SETS_BPF_H

#define SNAME_SEED_EXACT  0xcbf29ce484222325ULL
#define SNAME_SEED_PREFIX 0x84222325cbf29ce4ULL
#define SNAME_SEED_SUFFIX 0x2325cbf29ce48422ULL
#define SNAME_WILD        0x57494c4453455453ULL
#define SNAME_PRIME       0x100000001b3ULL
#define SNAME_MAX         64

/* Snapshot and device-mapper ioctls (M13): type and number only. */
#define BTRFS_IOCTL_MAGIC     0x94
#define BTRFS_SNAP_DESTROY    15
#define BTRFS_SNAP_DESTROY_V2 63
#define BTRFS_SUBVOL_SETFLAGS 26
#define DM_IOCTL_MAGIC        0xfd
#define DM_REMOVE_ALL         1
#define DM_DEV_REMOVE         4
#define DM_TABLE_CLEAR        10
#define ZFS_IOC_DESTROY       0x5a18
#define ZFS_IOC_DESTROY_SNAPS 0x5a3b
#define S_IFBLK               0060000
#define S_IFCHR               0020000

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, struct set_dir_val);
} protected_dir SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct set_name_key);
    __type(value, __u32);
} set_names SEC(".maps");

/* Directories that anchor names: value bit d set when names exist at depth d. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} set_anchors SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sets_cfg);
} sets_cfg SEC(".maps");

/*
 * Name buffers, hashes, the object key of each of the three ancestors and
 * the lookup key: per CPU, never pinned (LSM programs do not nest). Kept off
 * set_bits_at's stack, which adds to its caller's in the 512-byte limit.
 */
struct sets_scratch {
    char head[SNAME_MAX];
    char tail[SNAME_MAX];
    struct sname h[3];
    struct obj_key a[3];
    struct set_name_key k;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sets_scratch);
} sets_scratch SEC(".maps");

static __always_inline struct sets_cfg *scfg(void)
{
    __u32 z = 0;
    return bpf_map_lookup_elem(&sets_cfg, &z);
}

/*
 * FNV-1a of t[(from + i) & (SNAME_MAX - 1)] for i < n, from `seed`, without a
 * branch: every byte is hashed and the result kept only below n. A loop that
 * stopped at n refined n's bounds at every byte and the verifier carried
 * each way out as a state of its own (E2BIG on 6.12, as hash_bytes in
 * memory.bpf.c). The barriers keep the mask from becoming a comparison.
 */
static __always_inline __u64 sname_hash(const char *t, __u32 from, __u32 n, __u64 seed)
{
    __u64 h = seed;
    __u64 len = n;
    for (int i = 0; i < SNAME_MAX - 1; i++) {
        __u64 d = (__u64)i - len;
        barrier_var(d);
        __u64 keep = (__u64)0 - (d >> 63);
        barrier_var(keep);
        __u64 next = (h ^ (__u8)t[(from + i) & (SNAME_MAX - 1)]) * SNAME_PRIME;
        h = (next & keep) | (h & ~keep);
    }
    return h;
}

/*
 * The hashes of the name read into s->head (and its last SNAME_MAX - 1 bytes
 * into s->tail when it is longer), `len` bytes long (design 1.6 compiled
 * forms): exact (names of at most SNAME_MAX - 1 bytes), the prefix of each
 * configured length from its first bytes, the suffix of each configured
 * length from its last bytes. A global function: the verifier checks it once
 * per program, not again on every path that reaches a name lookup (three
 * names per lookup made the sp_t1_* programs E2BIG on 6.12). Returns 1 when
 * the hashes were computed.
 */
__noinline int sname_hashes(struct sets_scratch *s, struct sets_cfg *c, struct sname *h, __u32 len)
{
    if (!s || !c || !h || len == 0)
        return 0;
    __u32 hn = len < SNAME_MAX ? len : SNAME_MAX - 1;
    __u32 tn = hn;
    __u32 np = c->n_prefix < SETS_LENS ? c->n_prefix : SETS_LENS;
    __u32 ns = c->n_suffix < SETS_LENS ? c->n_suffix : SETS_LENS;
    h->exact = len < SNAME_MAX ? sname_hash((const char *)s->head, 0, hn, SNAME_SEED_EXACT) : 0;
#pragma unroll
    for (int j = 0; j < SETS_LENS; j++) {
        __u32 l = j < (int)np ? c->prefix_lens[j] : 0;
        if (l != 0 && l <= hn)
            h->prefix[j] = sname_hash((const char *)s->head, 0, l, SNAME_SEED_PREFIX);
    }
    const char *t = len >= SNAME_MAX ? (const char *)s->tail : (const char *)s->head;
#pragma unroll
    for (int j = 0; j < SETS_LENS; j++) {
        __u32 l = c->suffix_lens[j];
        if (j >= (int)ns || l == 0 || l > tn)
            continue;
        h->suffix[j] = sname_hash(t, tn - l, l, SNAME_SEED_SUFFIX);
    }
    h->ok = 1;
    return 1;
}

/* The hashes of a dentry's name into *h (sname_hashes); h->ok 0 when it has none. */
static __always_inline void sname_of(struct dentry *d, struct sets_cfg *c, struct sets_scratch *s, struct sname *h)
{
    h->ok = 0;
    h->exact = 0;
#pragma unroll
    for (int j = 0; j < SETS_LENS; j++) {
        h->prefix[j] = 0;
        h->suffix[j] = 0;
    }
    if (!d)
        return;
    __u32 len = BPF_CORE_READ(d, d_name.len);
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    if (len == 0 || !name)
        return;
    __u32 hn = len < SNAME_MAX ? len : SNAME_MAX - 1;
    if (bpf_probe_read_kernel(s->head, hn & (SNAME_MAX - 1), name) < 0)
        return;
    if (len >= SNAME_MAX) {
        if (bpf_probe_read_kernel(s->tail, (SNAME_MAX - 1) & (SNAME_MAX - 1), name + (len - (SNAME_MAX - 1))) < 0)
            return;
    }
    sname_hashes(s, c, h, len);
}

/* One lookup; adds its value to *inc or, for an exclusion, to *exc. */
static __always_inline void sname_hit(struct set_name_key *k, __u64 hash, __u32 *inc, __u32 *exc)
{
    if (!hash)
        return;
    k->name = hash;
    __u32 *v = bpf_map_lookup_elem(&set_names, k);
    if (!v)
        return;
    if (*v & NM_NOT)
        *exc |= *v & SM_BITS;
    else
        *inc |= *v & (SM_BITS | NM_SUBTREE);
}

/* Every entry of name `h` at (anchor, depth, chain); exclusions removed at this level. */
static __always_inline __u32 sname_level(struct sets_scratch *s, const struct obj_key *anchor, __u32 depth,
                                         __u64 chain, const struct sname *h, __u32 *exc)
{
    if (!h->ok)
        return 0;
    struct set_name_key *k = &s->k;
    k->anchor = *anchor;
    k->depth = depth;
    k->pad = 0;
    k->chain = chain;
    k->name = 0;
    __u32 inc = 0;
    __u32 x = 0;
    sname_hit(k, h->exact, &inc, &x);
    sname_hit(k, SNAME_WILD, &inc, &x);
#pragma unroll
    for (int j = 0; j < SETS_LENS; j++) {
        sname_hit(k, h->prefix[j], &inc, &x);
        sname_hit(k, h->suffix[j], &inc, &x);
    }
    *exc |= x;
    return inc & ~x;
}

static __always_inline __u64 chain_next(__u64 chain, __u64 comp)
{
    return mix64(chain ^ comp);
}

/* The anchor bits of directory `d` (set_anchors), and its key. */
static __always_inline __u32 anchor_of(struct dentry *d, struct obj_key *k)
{
    if (!d)
        return 0;
    struct inode *i = BPF_CORE_READ(d, d_inode);
    if (!i || !obj_key_of(i, k, NULL))
        return 0;
    __u32 *v = bpf_map_lookup_elem(&set_anchors, k);
    return v ? *v : 0;
}

static __always_inline struct dentry *parent_of(struct dentry *d)
{
    if (!d)
        return NULL;
    struct dentry *p = BPF_CORE_READ(d, d_parent);
    return p == d ? NULL : p;
}

/* The set bits the names give dentry `d0` (`name_bits` in prx-sd-trust setmap.rs). */
static __always_inline __u32 sets_name_bits(struct sets_cfg *c, struct sets_scratch *s, struct dentry *d0,
                                            __u32 *exc)
{
    if (!c->names)
        return 0;
    struct dentry *p1 = parent_of(d0);
    struct dentry *p2 = parent_of(p1);
    struct dentry *p3 = parent_of(p2);
    struct obj_key *a1 = &s->a[0];
    struct obj_key *a2 = &s->a[1];
    struct obj_key *a3 = &s->a[2];
    __u32 m1 = anchor_of(p1, a1);
    __u32 m2 = anchor_of(p2, a2);
    __u32 m3 = anchor_of(p3, a3);
    if (!(m1 & 1) && !(m2 & 3) && !(m3 & 7))
        return 0;
    sname_of(d0, c, s, &s->h[0]);
    __u32 out = 0;
    if (m1 & 1)
        out |= sname_level(s, a1, 0, 0, &s->h[0], exc);
    if (!(m2 & 3) && !(m3 & 7))
        return out;
    sname_of(p1, c, s, &s->h[1]);
    __u64 e1 = s->h[1].exact;
    if (m2 & 2) {
        if (e1)
            out |= sname_level(s, a2, 1, chain_next(0, e1), &s->h[0], exc);
        out |= sname_level(s, a2, 1, chain_next(0, SNAME_WILD), &s->h[0], exc);
    }
    if (m2 & 1) {
        __u32 v = sname_level(s, a2, 0, 0, &s->h[1], exc);
        if (v & NM_SUBTREE)
            out |= v;
    }
    if (!(m3 & 7))
        return out;
    sname_of(p2, c, s, &s->h[2]);
    __u64 e2 = s->h[2].exact;
#pragma unroll
    for (int i = 0; i < 2; i++) {
        __u64 c2 = i ? SNAME_WILD : e2;
        if (!c2)
            continue;
        __u64 ch2 = chain_next(0, c2);
        if (m3 & 4) {
            if (e1)
                out |= sname_level(s, a3, 2, chain_next(ch2, e1), &s->h[0], exc);
            out |= sname_level(s, a3, 2, chain_next(ch2, SNAME_WILD), &s->h[0], exc);
        }
        if (m3 & 2) {
            __u32 v = sname_level(s, a3, 1, ch2, &s->h[1], exc);
            if (v & NM_SUBTREE)
                out |= v;
        }
    }
    if (m3 & 1) {
        __u32 v = sname_level(s, a3, 0, 0, &s->h[2], exc);
        if (v & NM_SUBTREE)
            out |= v;
    }
    return out;
}

/*
 * The address `p` holds, as a scalar. A global function cannot take a kernel
 * object as a pointer (a pointer argument must be memory of the type's
 * size, and a trusted pointer is no scalar); one that only reads the object
 * through BPF_CORE_READ takes its address this way, copied through the
 * program's own stack.
 */
static __always_inline __u64 kaddr(const void *p)
{
    __u64 v = 0;
    bpf_probe_read_kernel(&v, sizeof(v), &p);
    return v;
}

/*
 * The set bits of the dentry at address `dv` (positive or negative):
 * members, subtree directories on the way up, names, minus exclusions; plus
 * the object's own HOLDING and ANCHOR_ANCESTOR flags. *key gets the object's
 * key when it has one (0 otherwise). A global function, checked once per
 * program: inlined, a rename's four checks walked the name lookups again on
 * every path the check before left, and sp_t1_inode_rename_* went E2BIG on
 * 6.12.
 */
__noinline __u32 set_bits_at(__u64 dv, struct obj_key *key)
{
    struct dentry *d = (struct dentry *)dv;
    struct sets_cfg *c = scfg();
    __u32 z = 0;
    struct sets_scratch *s = bpf_map_lookup_elem(&sets_scratch, &z);
    if (!key || !c || !s || !c->loaded || !d)
        return 0;
    __u32 out = 0;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    if (inode && obj_key_of(inode, &k, NULL)) {
        __u32 *m = bpf_map_lookup_elem(&protected_inode, &k);
        if (m)
            out |= *m;
        struct set_dir_val *own = bpf_map_lookup_elem(&protected_dir, &k);
        if (own) {
            out |= own->subtree;
            if (own->flags & PD_HOLDING)
                out |= SM_HOLDING;
            if (own->flags & PD_ANCHOR_ANCESTOR)
                out |= SM_ANCHOR_UP;
        }
    }
    *key = k;
    struct dentry *a = parent_of(d);
    for (int i = 0; i < SETS_WALK; i++) {
        if (!a)
            break;
        struct inode *ai = BPF_CORE_READ(a, d_inode);
        struct obj_key ak = {};
        if (ai && obj_key_of(ai, &ak, NULL)) {
            struct set_dir_val *v = bpf_map_lookup_elem(&protected_dir, &ak);
            if (v)
                out |= v->subtree;
        }
        a = parent_of(a);
    }
    __u32 exc = 0;
    out |= sets_name_bits(c, s, d, &exc);
    return out & ~exc & SM_BITS;
}

static __always_inline __u32 set_bits(struct dentry *d, struct obj_key *key)
{
    return d ? set_bits_at(kaddr(d), key) : 0;
}

/* The refusal rule (1 to 6 for A1 to A6) of a file operation on an object with set bits `s`; 0: none. */
static __always_inline __u32 set_rule(__u32 s, __u32 op, bool own_created, bool pkgfile, bool root, bool blockdev)
{
    bool write = op == SOP_WRITE;
    bool create = op == SOP_CREATE;
    bool unlink = op == SOP_UNLINK;
    bool rmdir = op == SOP_RMDIR;
    bool rename = op == SOP_RENAME || op == SOP_INTO;
    bool link = op == SOP_LINK || op == SOP_LINK_INTO;
    bool into = op == SOP_INTO || op == SOP_LINK_INTO;
    bool modifies = write || create || unlink || rename || link || rmdir;
    if ((s & SM_CRED) && !own_created)
        return 1;
    if ((s & SM_HOLDING) && (rename || rmdir))
        return 1;
    bool own_db = pkgfile && (s & SM_PKGDB) && !(s & SM_REPOMETA);
    if (((s & SM_SECTOOLS) || ((s & SM_ANCHORS) && !own_db)) && modifies)
        return 6;
    if ((s & SM_ANCHOR_UP) && (rename || rmdir))
        return 6;
    if ((s & (SM_KCODE | SM_KCTL)) && (write || create || rename || link))
        return 5;
    if ((s & SM_BACKUPS) && (write || unlink || rename || rmdir || link))
        return 2;
    /* A raw device: any open (a read bypasses the credential set; root's SG_IO writes through a read-only fd). */
    if ((blockdev || (s & SM_RAWDEV)) && (write || op == SOP_READ))
        return 2;
    if ((s & SM_PERSIST) && (write || create || into))
        return 3;
    if (root && (s & SM_INITCTL) && write)
        return 6;
    return 0;
}

static __always_inline void set_refused(struct task_struct *cur, struct proc_trust *p, __u32 rule, __u32 op,
                                        __u32 bits, const struct obj_key *k)
{
    sp_cnt(SPC_SET_REFUSALS);
    emit(EV_SET_REFUSED, cur, p->tree_id, p->flags, rule | (op << 8) | ((bits & 0xffff) << 16),
         k && k->ino ? k : NULL);
}

static __always_inline bool is_blk(struct inode *inode)
{
    __u16 mode = BPF_CORE_READ(inode, i_mode);
    return (mode & S_IFMT) == S_IFBLK;
}

/*
 * The set check of a governed operation `op` on dentry `d`; -EPERM when
 * refused (and recorded). `inode` is the object for the block-device rule
 * (NULL for a name).
 */
static __always_inline int set_check(struct task_struct *cur, struct proc_trust *p, struct dentry *d, __u32 op)
{
    struct obj_key k = {};
    __u32 bits = set_bits(d, &k);
    struct inode *inode = d ? BPF_CORE_READ(d, d_inode) : NULL;
    bool blockdev = (op == SOP_WRITE || op == SOP_READ) && inode && is_blk(inode);
    if (!bits && !blockdev)
        return 0;
    bool own = false;
    if ((bits & SM_CRED) && k.ino) {
        __u64 *t = bpf_map_lookup_elem(&tree_created, &k);
        own = t && *t == p->tree_id;
    }
    __u32 rule = set_rule(bits, op, own, p->flags & PT_PKGFILE, task_rootcred(cur), blockdev);
    if (!rule)
        return 0;
    set_refused(cur, p, rule, op, bits, &k);
    return -EPERM;
}

/* Snapshot destruction ioctls (A2, M13); the ZFS ones only on a character device named "zfs". */
static __always_inline bool snapshot_ioctl(struct file *file, unsigned int cmd)
{
    __u32 type = (cmd >> 8) & 0xff;
    __u32 nr = cmd & 0xff;
    if (type == BTRFS_IOCTL_MAGIC &&
        (nr == BTRFS_SNAP_DESTROY || nr == BTRFS_SNAP_DESTROY_V2 || nr == BTRFS_SUBVOL_SETFLAGS))
        return true;
    if (type == DM_IOCTL_MAGIC && (nr == DM_REMOVE_ALL || nr == DM_DEV_REMOVE || nr == DM_TABLE_CLEAR))
        return true;
    if (cmd != ZFS_IOC_DESTROY && cmd != ZFS_IOC_DESTROY_SNAPS)
        return false;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || (BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFCHR)
        return false;
    char name[4] = {};
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (!d || BPF_CORE_READ(d, d_name.len) != 3)
        return false;
    if (bpf_probe_read_kernel(name, 3, BPF_CORE_READ(d, d_name.name)) < 0)
        return false;
    return name[0] == 'z' && name[1] == 'f' && name[2] == 's';
}

static __always_inline int t1_file_ioctl(struct file *file, unsigned int cmd)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !file || !snapshot_ioctl(file, cmd))
        return 0;
    set_refused(cur, p, 2, SOP_IOCTL, SM_BACKUPS, NULL);
    return -EPERM;
}

SEC("lsm/file_ioctl")
int BPF_PROG(sp_t1_file_ioctl_lsm, struct file *file, unsigned int cmd, unsigned long arg)
{
    return t1_file_ioctl(file, cmd);
}

SEC("fmod_ret/security_file_ioctl")
int BPF_PROG(sp_t1_file_ioctl_fmod, struct file *file, unsigned int cmd, unsigned long arg)
{
    return t1_file_ioctl(file, cmd);
}

#endif /* PRXSD_SETS_BPF_H */
