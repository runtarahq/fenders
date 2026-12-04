// Outbound access fixed at launch: TCP destinations in FENDERS_TCP_ALLOW and
// the DNS server. All connection state is protected by fd_lock. The guest
// never receives the management control socket.
static pthread_cond_t network_changed;
static pthread_once_t network_changed_once=PTHREAD_ONCE_INIT;
static void network_changed_init(void) {
    pthread_condattr_t attr;
    if(pthread_condattr_init(&attr) || pthread_condattr_setclock(&attr,CLOCK_MONOTONIC) || pthread_cond_init(&network_changed,&attr))
        fail("network condvar");
    pthread_condattr_destroy(&attr);
}
static void network_changed_ready(void) {pthread_once(&network_changed_once,network_changed_init);}
// Lifetime bytes accepted by host sockets created for guest outbound traffic.
// TLS records and DNS payloads count; ingress, file I/O, packet headers and
// retransmissions do not. Protected by fd_lock, including snapshot reads.
static uint64_t network_tx_bytes;
static int network_tx_measured=1;
// Optional admission ceiling, shared by every outbound descriptor and dup.
// The authority is cumulative for this execution; it is never reset by renewals.
static int network_budget_enabled,network_budget_authorized;
static uint64_t network_budget_revision,network_budget_deadline,network_budget_ceiling;
static uint64_t network_tx_reserved;
static uint64_t network_now(void);
#include "network_meter.inc"
static long network_account_tx(struct descriptor *desc,long count,size_t reserved) {
    if(desc->network) {
        pthread_mutex_lock(&fd_lock);
        if(count>0) {
            if(UINT64_MAX-network_tx_bytes<(uint64_t)count)__atomic_store_n(&network_tx_measured,0,__ATOMIC_RELAXED);
            else if(network_tx_measured)__atomic_store_n(&network_tx_bytes,network_tx_bytes+(uint64_t)count,__ATOMIC_RELAXED);
        }
        network_tx_reserved-=reserved;
        __atomic_store_n(&network_tx_inflight,network_tx_inflight-1,__ATOMIC_RELAXED);network_publish_locked();
        pthread_mutex_unlock(&fd_lock);
    }
    return count;
}
static void network_usage(uint64_t *bytes,int *measured) {
    pthread_mutex_lock(&fd_lock);
    *bytes=network_tx_bytes;*measured=network_tx_measured;
    pthread_mutex_unlock(&fd_lock);
}
static struct descriptor *network_io_descriptor(uint64_t guest) {
    struct descriptor *desc=lease_descriptor(guest);if(!desc)return NULL;
    pthread_mutex_lock(&fd_lock);
    int revoked=desc->network && desc->network->revoked;
    pthread_mutex_unlock(&fd_lock);
    return revoked?NULL:desc;
}
static long network_write(uint64_t guest,void *buffer,size_t size) {
    struct descriptor *desc=network_io_descriptor(guest);if(!desc)return -EBADF;
    long error=network_begin_tx(desc,size);if(error)return error;
    return network_account_tx(desc,result(write(desc->fd,buffer,size)),size);
}
static long network_writev(uint64_t guest,const struct iovec *vectors,int count) {
    struct descriptor *desc=network_io_descriptor(guest);if(!desc)return -EBADF;
    size_t size=0;if(count<0 || count>64)return -EINVAL;
    for(int i=0;i<count;i++) {
        if(vectors[i].iov_len>(size_t)SSIZE_MAX-size)return -EINVAL;
        size+=vectors[i].iov_len;
    }
    long error=network_begin_tx(desc,size);if(error)return error;
    return network_account_tx(desc,result(writev(desc->fd,vectors,count)),size);
}
static long network_send(uint64_t guest,void *buffer,size_t size,int flags) {
    struct descriptor *desc=network_io_descriptor(guest);if(!desc)return -EBADF;
    long error=network_begin_tx(desc,size);if(error)return error;
    return network_account_tx(desc,result(send(desc->fd,buffer,size,flags|MSG_NOSIGNAL)),size);
}

static uint64_t network_now(void) {
    // BOOTTIME is monotonic and includes host suspension. Suspending the host
    // must not extend network authority after the control plane expires it.
    struct timespec now;if(clock_gettime(CLOCK_BOOTTIME,&now))fail("network clock");
    return (uint64_t)now.tv_sec*1000000000ull+(uint64_t)now.tv_nsec;
}
static int network_number(const char *text,uint64_t *value) {
    if(!*text)return 0;
    for(const char *p=text;*p;p++)if(*p<'0' || *p>'9')return 0;
    char *end;errno=0;unsigned long long number=strtoull(text,&end,10);
    if(errno || *end)return 0;
    *value=number;return 1;
}
#include "network_budget.inc"
static int network_parse(char *text,struct sockaddr_in *entries,unsigned *count) {
    *count=0;if(!*text || !strcmp(text,"-"))return 1;
    // Reject empty entries; strtok alone would silently accept them.
    if(*text==',' || text[strlen(text)-1]==',' || strstr(text,",,"))return 0;
    char *save=NULL;
    for(char *entry=strtok_r(text,",",&save);entry;entry=strtok_r(NULL,",",&save)) {
        char *colon=strrchr(entry,':');uint64_t port;
        if(!colon || *count==32)return 0;
        *colon++=0;
        struct sockaddr_in address={.sin_family=AF_INET};
        if(!network_number(colon,&port) || !port || port>65535 || inet_pton(AF_INET,entry,&address.sin_addr)!=1)return 0;
        address.sin_port=htons((uint16_t)port);
        for(unsigned i=0;i<*count;i++)if(entries[i].sin_addr.s_addr==address.sin_addr.s_addr && entries[i].sin_port==address.sin_port)return 0;
        entries[(*count)++]=address;
    }
    return 1;
}
static int network_contains(const struct sockaddr_in *entries,unsigned count,const struct sockaddr_in *address) {
    if(address->sin_family!=AF_INET)return 0;
    for(unsigned i=0;i<count;i++)if(entries[i].sin_addr.s_addr==address->sin_addr.s_addr && entries[i].sin_port==address->sin_port)return 1;
    return 0;
}
static int destination_allowed_locked(int type,const struct sockaddr_in *address) {
    if(address->sin_family!=AF_INET)return 0;
    if(type==SOCK_DGRAM)return dns_server.sin_addr.s_addr!=INADDR_ANY && address->sin_addr.s_addr==dns_server.sin_addr.s_addr && address->sin_port==dns_server.sin_port;
    return type==SOCK_STREAM && network_contains(tcp_allow,tcp_allow_count,address);
}
// How fast a guest may make sockets and connect them. Neither sends a byte
// the meter counts, yet each costs the host what no cgroup accounts to the
// run: connection-tracking entries, ports held after a close, and connection
// attempts sent from the node's address. A run has NETWORK_OPENS_BURST of
// these calls at once and NETWORK_OPENS_PER_SECOND after; past that a call is
// refused with EAGAIN, as a caller that should try again is.
#define NETWORK_OPENS_BURST 1000u
#define NETWORK_OPENS_PER_SECOND 200u
#define NETWORK_OPEN_NS (1000000000ull/NETWORK_OPENS_PER_SECOND)
static uint64_t network_opens_spent,network_opens_refused;
static int network_open_admitted(void) {
    pthread_mutex_lock(&fd_lock);
    // `spent` is the time by which what was used is paid back: never further
    // behind now than a whole burst.
    uint64_t now=network_now(),floor=now>NETWORK_OPENS_BURST*NETWORK_OPEN_NS?now-NETWORK_OPENS_BURST*NETWORK_OPEN_NS:0;
    if(network_opens_spent<floor)network_opens_spent=floor;
    int admitted=network_opens_spent+NETWORK_OPEN_NS<=now;
    if(admitted)network_opens_spent+=NETWORK_OPEN_NS;
    else if(!network_opens_refused++)fprintf(DIAGNOSTICS,"sockets and connections refused: more than %u at once and %u a second\n",NETWORK_OPENS_BURST,NETWORK_OPENS_PER_SECOND);
    pthread_mutex_unlock(&fd_lock);
    return admitted;
}
static int guest_network_fd(int host,int type) {
    if(host<0)return -errno;
    struct network_connection *connection=calloc(1,sizeof(*connection));
    if(!connection){close(host);return -ENOMEM;}
    connection->refs=1;connection->type=type;
    return guest_fd_install(host,-1,connection);
}
static int guest_duplicate(uint64_t guest,int command) {
    struct descriptor *desc=lease_descriptor(guest);if(!desc)return -EBADF;
    int duplicate=fcntl(desc->fd,command,3);
    pthread_mutex_lock(&fd_lock);
    if(desc->network)++desc->network->refs;
    pthread_mutex_unlock(&fd_lock);
    return guest_fd_install(duplicate,desc->mount,desc->network);
}
static long network_connect(uint64_t guest,const struct sockaddr_in *address) {
    struct descriptor *desc=lease_descriptor(guest);if(!desc)return -EBADF;
    pthread_mutex_lock(&fd_lock);
    struct network_connection *connection=desc->network;
    if(!connection || connection->revoked || !destination_allowed_locked(connection->type,address)) {
        pthread_mutex_unlock(&fd_lock);return -EACCES;
    }
    // Never retarget a socket after it has an identity, including through dup.
    if(connection->assigned && (connection->peer.sin_addr.s_addr!=address->sin_addr.s_addr || connection->peer.sin_port!=address->sin_port)) {
        pthread_mutex_unlock(&fd_lock);return -EACCES;
    }
    connection->peer=*address;connection->assigned=1;
    pthread_mutex_unlock(&fd_lock);
    // A socket may be connected again after a refusal: each attempt counts.
    if(!network_open_admitted())return -EAGAIN;
    return result(connect(desc->fd,(const void *)address,sizeof(*address)));
}
// A datagram socket hears only the resolver: bound or about to send, it is
// connected to it, and the host drops what any other source sends to its
// port. Without a resolver, datagram bind/connect is refused.
static long network_resolver_only(uint64_t guest) {
    struct descriptor *desc=lease_descriptor(guest);if(!desc)return -EBADF;
    pthread_mutex_lock(&fd_lock);
    struct network_connection *connection=desc->network;
    if(!connection || connection->revoked || connection->type!=SOCK_DGRAM || dns_server.sin_addr.s_addr==INADDR_ANY) {
        pthread_mutex_unlock(&fd_lock);return -EACCES;
    }
    int wanted=!connection->assigned;
    pthread_mutex_unlock(&fd_lock);
    if(!wanted)return 0;
    long rc=result(connect(desc->fd,(const void *)&dns_server,sizeof(dns_server)));
    if(!rc){pthread_mutex_lock(&fd_lock);connection->peer=dns_server;connection->assigned=1;pthread_mutex_unlock(&fd_lock);}
    return rc;
}
static long network_sendto(uint64_t guest,void *buffer,size_t size,int flags,const struct sockaddr_in *address) {
    struct descriptor *desc=lease_descriptor(guest);if(!desc)return -EBADF;
    pthread_mutex_lock(&fd_lock);
    struct network_connection *connection=desc->network;
    // Stream I/O must use its connected peer. DNS is the only datagram path.
    int allowed=connection && !connection->revoked && connection->type==SOCK_DGRAM && destination_allowed_locked(connection->type,address);
    pthread_mutex_unlock(&fd_lock);
    if(!allowed)return -EACCES;
    long error=network_resolver_only(guest);if(error)return error;
    error=network_begin_tx(desc,size);if(error)return error;
    return network_account_tx(desc,result(sendto(desc->fd,buffer,size,flags|MSG_NOSIGNAL,(const void *)address,sizeof(*address))),size);
}
static void network_policy(void) {
    const char *budget=getenv("FENDERS_EGRESS_BUDGET");
    if(budget) {
        if(strcmp(budget,"1")){fprintf(DIAGNOSTICS,"invalid egress budget mode\n");exit(2);}
        network_budget_enabled=1;
        // How long a write short of allowance waits for a grant; none unless said.
        const char *wait=getenv("FENDERS_EGRESS_WAIT_MS");uint64_t milliseconds;
        if(wait) {
            if(!network_number(wait,&milliseconds) || milliseconds>30000){fprintf(DIAGNOSTICS,"invalid egress wait\n");exit(2);}
            network_budget_wait=milliseconds*1000000ull;
        }
    }
    const char *dns=getenv("FENDERS_DNS_SERVER");if(!dns)dns="0.0.0.0";
    dns_server.sin_family=AF_INET;dns_server.sin_port=htons(53);
    if(inet_pton(AF_INET,dns,&dns_server.sin_addr)!=1){fprintf(DIAGNOSTICS,"invalid DNS server\n");exit(2);}
    const char *policy=getenv("FENDERS_TCP_ALLOW");if(!policy)policy="-";
    char *copy=strdup(policy);if(!copy)fail("network allocation");
    if(!network_parse(copy,tcp_allow,&tcp_allow_count)){fprintf(DIAGNOSTICS,"invalid TCP policy\n");exit(2);}free(copy);
    // Leases and the start gate are gone: a launcher that still asks for
    // them gets a refusal rather than a run without them.
    if(getenv("FENDERS_NETWORK_DEADLINE_NS") || getenv("FENDERS_NETWORK_START_BLOCKED") ||
       getenv("FENDERS_EGRESS_FD") || getenv("FENDERS_EGRESS_PERIOD_FD") || getenv("FENDERS_OUTBOUND_REFUSAL_FD")) {
        fprintf(DIAGNOSTICS,"network leases, the start gate and meter files are no longer supported\n");exit(2);
    }
}
