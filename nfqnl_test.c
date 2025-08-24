#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <linux/netfilter.h>		/* for NF_ACCEPT */
#include <errno.h>

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <arpa/inet.h>
#include <string.h>


void dump(unsigned char* buf, int size) {
	int i;
	for (i = 0; i < size; i++) {
		if (i != 0 && i % 16 == 0)
			printf("\n");
		printf("%02X ", buf[i]);
	}
	printf("\n");
}

int extract_host(const unsigned char *payload, int len, char *out, size_t buf_size) {
    const char *key = "Host:";
    const unsigned char *start = (const unsigned char*)strstr((const char*)payload, key);
    if (!start) return 0;

    start += strlen(key);        // "Host:" 바로 뒤로 이동
    while (*start == ' ' || *start == '\t') start++;
    const unsigned char *end = (const unsigned char*)strstr((const char*)start, "\r\n");
    if (!end) return 0;

    size_t len_host = end - start;
    if (len_host >= buf_size) len_host = buf_size - 1;

    memcpy(out, start, len_host);
    out[len_host] = '\0';
    return 1;
}



/* returns packet id */
static u_int32_t print_pkt(struct nfq_data *tb,
                           const char *blocked_host,
                           int *flag)
{
    int id = 0;
    struct nfqnl_msg_packet_hdr *ph;
    unsigned char *data;
    int ret;

    ph = nfq_get_msg_packet_hdr(tb);
    if (ph) id = ntohl(ph->packet_id);

    ret = nfq_get_payload(tb, &data);
    if (ret <= 0) return id;

    // IP header length
    int ip_hl = (data[0] & 0x0F) * 4;
    if (ret < ip_hl + 20) return id;

    unsigned char *tcp = data + ip_hl;
    int tcp_hl = ((tcp[12] >> 4) & 0x0F) * 4;
    if (ret < ip_hl + tcp_hl) return id;

    unsigned char *l7 = tcp + tcp_hl;
    int l7_len = ret - (ip_hl + tcp_hl);

    uint16_t dport = ntohs(*(uint16_t*)(tcp+2));
    if (dport == 80 && l7_len > 0) {
        char host[256];
        if (extract_host(l7, l7_len, host, sizeof(host))) {
            printf("[HTTP] Host=%s\n", host);
            if (strcmp(host, blocked_host) == 0) {
                *flag = 1;
            }
        }
    }
    return id;
}



static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfa, void *data)
{
    const char *blocked_host = (const char*)data;
    int check = 0;

    u_int32_t id = print_pkt(nfa, blocked_host, &check);

    if (check) {
        printf(">> DROP host=%s\n", blocked_host);
        return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
    }
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
}


int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <blocked_host>\n", argv[0]);
        return 1;
    }
    const char *blocked_host = argv[1];
    struct nfq_handle *h;
    struct nfq_q_handle *qh;
    struct nfnl_handle *nh;
    int fd;
    int rv;
    char buf[4096] __attribute__ ((aligned));

    printf("opening library handle\n");
    h = nfq_open();
    if (!h) {
        fprintf(stderr, "error during nfq_open()\n");
        exit(1);
    }

    printf("unbinding existing nf_queue handler for AF_INET (if any)\n");
    if (nfq_unbind_pf(h, AF_INET) < 0) {
        fprintf(stderr, "error during nfq_unbind_pf()\n");
        exit(1);
    }

    printf("binding nfnetlink_queue as nf_queue handler for AF_INET\n");
    if (nfq_bind_pf(h, AF_INET) < 0) {
        fprintf(stderr, "error during nfq_bind_pf()\n");
        exit(1);
    }

    printf("binding this socket to queue '0'\n");
    qh = nfq_create_queue(h, 0, &cb, (void*)blocked_host); // use GPT..
    if (!qh) {
        fprintf(stderr, "error during nfq_create_queue()\n");
        exit(1);
    }

    printf("setting copy_packet mode\n");
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        fprintf(stderr, "can't set packet_copy mode\n");
        exit(1);
    }

    fd = nfq_fd(h);

    for (;;) {
        if ((rv = recv(fd, buf, sizeof(buf), 0)) >= 0) {
            // printf("pkt received\n");
            nfq_handle_packet(h, buf, rv);
            continue;
        }
        /* if your application is too slow to digest the packets that
         * are sent from kernel-space, the socket buffer that we use
         * to enqueue packets may fill up returning ENOBUFS. Depending
         * on your application, this error may be ignored. nfq_nlmsg_verdict_putPlease, see
         * the doxygen documentation of this library on how to improve
         * this situation.
         */
        if (rv < 0 && errno == ENOBUFS) {
            printf("losing packets!\n");
            continue;
        }
        perror("recv failed");
        break;
    }

    printf("unbinding from queue 0\n");
    nfq_destroy_queue(qh);

    #ifdef INSANE
    /* normally, applications SHOULD NOT issue this command, since
     * it detaches other programs/sockets from AF_INET, too ! */
    printf("unbinding from AF_INET\n");
    nfq_unbind_pf(h, AF_INET);
    #endif

    printf("closing library handle\n");
    nfq_close(h);

    exit(0);
}
