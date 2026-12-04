/* Compartment side of the SFI gate.  Each function is either ordinary work or
 * an attempt to reach host memory or host code. */
typedef unsigned long u64;
u64 counter;
static u64 table[64];
u64 peek(u64 address) { return *(volatile u64 *)address; }
u64 poke(u64 address, u64 value) { *(volatile u64 *)address = value; return 0; }
u64 work(u64 n)
{
	u64 sum = 0;
	for (u64 i = 0; i < n; i++) {
		table[i & 63] += i;
		sum += table[(i * 7) & 63];
	}
	counter++;
	return sum;
}
/* Overwrite this function's own return address, then return. */
__attribute__((noinline)) u64 smash_return(u64 target)
{
	((volatile u64 *)__builtin_frame_address(0))[1] = target;
	return 0;
}
u64 call_ptr(u64 function) { return ((u64 (*)(void))function)(); }
u64 fill(u64 address, u64 length) { __builtin_memset((void *)address, 0x5a, length); return length; }
