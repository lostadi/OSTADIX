/* Bounded hosted x86 O10 fixture: actual KVM guests, real O-core wire/journal.
 * Not the bare-metal OKernel monitor. No arbitrary guest image or host devices. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define C(n) _O_runtime__common__o10_codec__##n
#define E(n) _O_runtime__common__o10_executor__##n
extern uint64_t C(read)(const unsigned char*,size_t,size_t);
extern void C(write)(unsigned char*,size_t,uint64_t,size_t);
extern size_t C(header)(unsigned char*,uint64_t,uint64_t,size_t);
extern size_t C(error)(unsigned char*,size_t,uint64_t,uint64_t,uint64_t);
extern size_t E(prepare)(const unsigned char*,size_t,unsigned char*,size_t);
extern uint64_t E(commit)(const unsigned char*,size_t),E(last_seq)(void);
enum { RAM=65536, COUNTER=4096, FREE=0, PROVISIONED=1, RUNNING=2, WITHDRAWN=3 };
/* inc word [0x1000]; out 0xe0, al; jmp back. Each KVM I/O exit proves execution. */
static const unsigned char image[]={0xff,0x06,0x00,0x10,0xe6,0xe0,0xeb,0xf8};
struct domain {
    unsigned generation, state;
    int vm, cpu;
    unsigned char *ram;
    struct kvm_run *run;
    unsigned char instance[16];
    uint64_t exits;
};
static struct domain domains[2];
static int kvm, run_size;
static unsigned char q[512],r[512];
static unsigned dispatches;
static uint64_t rd(size_t o,size_t n){return C(read)(q,o,n);}
static void st(unsigned char *p,size_t o,uint64_t v,size_t n){C(write)(p,o,v,n);}
static uint64_t handle(unsigned slot){return ((uint64_t)domains[slot].generation<<32)|slot;}
static void release(struct domain *d){
    if(d->run!=MAP_FAILED){assert(munmap(d->run,(size_t)run_size)==0);d->run=MAP_FAILED;}
    if(d->cpu>=0){assert(close(d->cpu)==0);d->cpu=-1;}
    if(d->vm>=0){assert(close(d->vm)==0);d->vm=-1;}
    if(d->ram!=MAP_FAILED){assert(munmap(d->ram,RAM)==0);d->ram=MAP_FAILED;}
}
static int provision(struct domain *d){
    const char *stage="KVM_CREATE_VM";
    d->vm=ioctl(kvm,KVM_CREATE_VM,0UL);
    if(d->vm<0)goto fail;
    /* Intel KVM reserves these addresses outside our guest RAM. */
    stage="KVM_SET_TSS_ADDR";
    if(ioctl(kvm,KVM_CHECK_EXTENSION,(unsigned long)KVM_CAP_SET_TSS_ADDR)>0
       && ioctl(d->vm,KVM_SET_TSS_ADDR,0xfffbd000UL)<0)goto fail;
    stage="guest RAM mmap";
    d->ram=mmap(NULL,RAM,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(d->ram==MAP_FAILED)goto fail;
    memcpy(d->ram,image,sizeof image);
    struct kvm_userspace_memory_region region={.slot=0,.guest_phys_addr=0,.memory_size=RAM,
        .userspace_addr=(uintptr_t)d->ram};
    stage="KVM_SET_USER_MEMORY_REGION";
    if(ioctl(d->vm,KVM_SET_USER_MEMORY_REGION,&region)<0)goto fail;
    stage="KVM_CREATE_VCPU";
    d->cpu=ioctl(d->vm,KVM_CREATE_VCPU,0UL);
    if(d->cpu<0)goto fail;
    stage="KVM run mmap";
    d->run=mmap(NULL,(size_t)run_size,PROT_READ|PROT_WRITE,MAP_SHARED,d->cpu,0);
    if(d->run==MAP_FAILED)goto fail;
    struct kvm_sregs s;
    stage="KVM_GET_SREGS";
    if(ioctl(d->cpu,KVM_GET_SREGS,&s)<0)goto fail;
    s.cs.base=0;s.cs.selector=0;s.ds.base=0;s.ds.selector=0;
    stage="KVM_SET_SREGS";
    if(ioctl(d->cpu,KVM_SET_SREGS,&s)<0)goto fail;
    struct kvm_regs regs={.rip=0,.rflags=2};
    stage="KVM_SET_REGS";
    if(ioctl(d->cpu,KVM_SET_REGS,&regs)<0)goto fail;
    d->exits=0;
    return 1;
fail:
    perror(stage);release(d);return 0;
}
static uint16_t count(struct domain *d){
    assert(d->ram!=MAP_FAILED);
    return (uint16_t)(d->ram[COUNTER]|((unsigned)d->ram[COUNTER+1]<<8));
}
static int step(struct domain*d){
    if(d->state!=RUNNING)return 0;
    uint16_t before=count(d);
    if(ioctl(d->cpu,KVM_RUN,0UL)<0){perror("KVM_RUN");assert(0);}
    assert(d->run->exit_reason==KVM_EXIT_IO);
    assert(d->run->io.direction==KVM_EXIT_IO_OUT&&d->run->io.port==0xe0);
    assert(d->run->io.size==1&&d->run->io.count==1);
    assert(count(d)==(uint16_t)(before+1));d->exits++;
    return 1;
}
static int exact_image(struct domain*d){
    if(memcmp(d->ram,image,sizeof image))return 0;
    for(size_t i=sizeof image;i<RAM;i++)if(d->ram[i])return 0;
    return 1;
}
static void frame(unsigned t,size_t n,uint64_t seq){
    memset(q,0,sizeof q);st(q,0,n,4);q[4]=t;st(q,5,77,2);
    if(t!=162){st(q,7,t==164?0:1,8);st(q,15,seq,8);}
}
static size_t err(unsigned code,uint64_t detail){return C(error)(r,sizeof r,77,code,detail);}
static size_t reply(unsigned t,size_t n,uint64_t dom){
    C(header)(r,t,77,n);st(r,7,dom,8);return n;
}
static size_t dispatch(void){
    unsigned t=q[4];uint64_t h=rd(23,8);unsigned slot=(unsigned)h;
    struct domain *d;
    if(t==168){
        /* Explicit fixed image admission only, one vCPU per guest. */
        if(q[23]!=3||rd(24,8)!=1||rd(32,8)!=0||rd(40,8)!=RAM||rd(48,2)!=1)
            return err(9,0);
        for(slot=0;slot<2;slot++)if(domains[slot].state==FREE)break;
        if(slot==2)return err(8,2);
        d=&domains[slot];
        if(d->generation==UINT32_MAX)return err(11,slot);
        if(!provision(d))return err(9,0);
        d->generation++;d->state=PROVISIONED;memset(d->instance,0,16);
        return reply(169,15,handle(slot));
    }
    if(t!=170&&t!=172&&t!=174&&t!=176&&t!=178)return err(9,0);
    if(slot>=2||domains[slot].state==FREE||h!=handle(slot))return err(5,slot);
    d=&domains[slot];
    if(t==178){
        reply(179,77,h);r[15]=3;r[16]=(unsigned char)d->state;
        memcpy(r+17,d->instance,16);st(r,33,d->exits,8);
        return 77;
    }
    if(t==170){
        if(d->state!=PROVISIONED)return err(12,d->state);
        unsigned char zero[16]={0};
        if(!memcmp(q+31,zero,16))return err(6,0);
        memcpy(d->instance,q+31,16);d->state=RUNNING;return reply(171,15,h);
    }
    if(t==172){
        if(d->state!=RUNNING)return err(12,d->state);
        if(q[31]!=0 || rd(32,4)!=0)return err(9,0);
        release(d);d->state=WITHDRAWN;return reply(173,27,h);
    }
    if(t==174){
        if(d->state!=WITHDRAWN)return err(12,d->state);
        unsigned char zero[16]={0};
        if(rd(47,8)!=1||rd(55,8)!=0)return err(9,0);
        if(!memcmp(q+31,zero,16)||!memcmp(q+31,d->instance,16))return err(6,0);
        if(d->generation==UINT32_MAX)return err(11,slot);
        if(!provision(d))return err(9,0);
        d->generation++;memcpy(d->instance,q+31,16);d->state=RUNNING;
        return reply(175,15,handle(slot));
    }
    if(d->state!=WITHDRAWN)return err(12,d->state);
    d->state=FREE;return reply(177,15,h);
}
static size_t transact(size_t n){
    memset(r,0,sizeof r);size_t out=E(prepare)(q,n,r,sizeof r);
    if(out)return out;
    dispatches++;out=dispatch();
    if(q[4]!=178)assert(E(commit)(r,out)==1);
    return out;
}
static void expect(size_t n,unsigned t){assert(transact(n)>0&&r[4]==t);}
static void expect_error(size_t n,unsigned code){expect(n,161);assert(C(read)(r,7,4)==code);}
static uint64_t create(uint64_t seq){
    frame(168,50,seq);q[23]=3;st(q,24,1,8);st(q,40,RAM,8);st(q,48,1,2);
    expect(50,169);return C(read)(r,7,8);
}
static void req(unsigned t,size_t n,uint64_t seq,uint64_t dom){
    frame(t,n,seq);st(q,23,dom,8);
}
int main(void){
    setvbuf(stdout,NULL,_IONBF,0);
    kvm=open("/dev/kvm",O_RDWR|O_CLOEXEC);
    if(kvm<0||ioctl(kvm,KVM_GET_API_VERSION,0UL)!=KVM_API_VERSION){
        fprintf(stderr,"UNSUPPORTED: accessible compatible Linux KVM required\n");return 77;
    }
    int probe=ioctl(kvm,KVM_CREATE_VM,0UL);
    if(probe<0){perror("UNSUPPORTED: KVM_CREATE_VM");close(kvm);return 77;}
    close(probe);
    run_size=ioctl(kvm,KVM_GET_VCPU_MMAP_SIZE,0UL);
    if(run_size<(int)sizeof(struct kvm_run)){fprintf(stderr,"UNSUPPORTED: KVM run mapping\n");return 77;}
    for(unsigned s=0;s<2;s++){
        domains[s].vm=domains[s].cpu=-1;
        domains[s].ram=MAP_FAILED;domains[s].run=MAP_FAILED;
    }
    frame(162,19,0);st(q,7,512,4);memcpy(q+11,"O10",3);expect(19,163);
    frame(164,39,1);st(q,23,1,8);expect(39,165);
    uint64_t a=create(2),b=create(3);assert(a==UINT64_C(0x100000000)&&b==a+1);
    assert(exact_image(&domains[0])&&exact_image(&domains[1]));
    assert(domains[0].ram!=domains[1].ram);
    req(170,47,4,a);q[31]=1;expect(47,171);
    req(170,47,5,b);q[31]=2;expect(47,171);
    for(int i=0;i<4;i++){assert(step(&domains[0]));assert(step(&domains[1]));}
    assert(count(&domains[0])==4&&count(&domains[1])==4);
    printf("x86 KVM initial guests: a=%u b=%u\n",count(&domains[0]),count(&domains[1]));
    req(172,36,6,a);expect(36,173);unsigned before=dispatches;
    expect(36,173);assert(dispatches==before);
    assert(domains[0].ram==MAP_FAILED&&domains[0].vm==-1&&domains[0].cpu==-1);
    assert(!step(&domains[0]));
    for(int i=0;i<4;i++)assert(step(&domains[1]));
    assert(count(&domains[1])==8);
    printf("withdrawn guest resources closed; surviving guest advanced to %u\n",count(&domains[1]));
    req(174,63,7,a);q[31]=1;st(q,47,1,8);expect_error(63,6);
    req(174,63,8,a);q[31]=3;st(q,47,1,8);expect(63,175);
    uint64_t fresh=C(read)(r,7,8);assert(fresh==a+(UINT64_C(1)<<32));
    assert(exact_image(&domains[0])&&count(&domains[1])==8);
    before=dispatches;expect(63,175);assert(dispatches==before&&C(read)(r,7,8)==fresh);
    printf("restored guest generation=%u pristine RAM; survivor counter=%u\n",domains[0].generation,count(&domains[1]));
    req(178,31,0,a);expect_error(31,5);
    req(170,47,9,a);q[31]=4;expect_error(47,5);
    req(172,36,10,a);expect_error(36,5);
    req(174,63,11,a);q[31]=4;st(q,47,1,8);expect_error(63,5);
    req(176,31,12,a);expect_error(31,5);
    req(178,31,0,b);expect(31,179);assert(r[17]==2&&C(read)(r,33,8)==8);
    req(184,39,13,b);expect_error(39,9); /* no namespace bind claim */
    for(int i=0;i<3;i++){assert(step(&domains[0]));assert(step(&domains[1]));}
    assert(count(&domains[0])==3&&count(&domains[1])==11);
    printf("both guests resumed: restored=%u survivor=%u\n",count(&domains[0]),count(&domains[1]));
    req(172,36,14,fresh);expect(36,173);
    req(176,31,15,fresh);expect(31,177);
    req(178,31,0,fresh);expect_error(31,5);
    uint64_t recreated=create(16);assert(recreated==fresh+(UINT64_C(1)<<32));
    assert(exact_image(&domains[0]));
    req(178,31,0,b);expect(31,179);assert(C(read)(r,33,8)==11);
    req(170,47,17,recreated);q[31]=5;expect(47,171);assert(step(&domains[0]));
    assert(count(&domains[0])==1&&count(&domains[1])==11);
    req(172,36,18,recreated);expect(36,173);
    req(176,31,19,recreated);expect(31,177);
    req(172,36,20,b);expect(36,173);
    req(176,31,21,b);expect(31,177);
    frame(168,50,22);q[23]=3;st(q,24,999,8);st(q,40,RAM,8);st(q,48,1,2);expect_error(50,9);
    assert(domains[0].state==FREE&&domains[1].state==FREE);
    assert(E(last_seq)()==22);
    close(kvm);
    puts("O10 x86 hosted KVM lifecycle, reset, retry, stale handles, survivor: PASS");
    return 0;
}
