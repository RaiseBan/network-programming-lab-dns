#include "dns_protocol.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

void domain_to_dns_format(const std::string& domain, unsigned char* dns_name) {
  int pos = 0;
  int label_start = 0;

  std::string dom = domain;
  if (dom.back() != '.') dom += '.';

  for (size_t i = 0; i < dom.length(); i++) {
    if (dom[i] == '.') {
      int label_len = i - label_start;
      dns_name[pos++] = label_len;
      for (int j = label_start; j < (int)i; j++) {
        dns_name[pos++] = dom[j];
      }
      label_start = i + 1;
    }
  }
  dns_name[pos] = 0;
}

std::string parse_dns_name(unsigned char* reader, unsigned char* buffer,
                           int* count) {
  std::string name;
  unsigned char* start = reader;
  unsigned char* ptr = reader;
  bool first = true;

  while (*ptr != 0) {
    if (*ptr >= 192) {
      if (ptr == start) {
        *count = 2;
      } else {
        *count = (ptr - start) + 2;
      }

      unsigned int offset = (*ptr) * 256 + *(ptr + 1) - 49152;
      ptr = buffer + offset;

      while (*ptr != 0) {
        if (*ptr >= 192) {
          unsigned int offset2 = (*ptr) * 256 + *(ptr + 1) - 49152;
          ptr = buffer + offset2;
        } else {
          if (!first) name += ".";
          first = false;

          int len = *ptr;
          ptr++;
          for (int i = 0; i < len; i++) {
            name += (char)(*ptr);
            ptr++;
          }
        }
      }
      return name;
    } else {
      if (!first) name += ".";
      first = false;

      int len = *ptr;
      ptr++;
      for (int i = 0; i < len; i++) {
        name += (char)(*ptr);
        ptr++;
      }
    }
  }

  *count = ptr - start + 1;
  return name;
}

int main(int argc, char* argv[]) {
  if (argc < 2) {
    printf("Usage: %s dns_name [server] [port]\n", argv[0]);
    return 1;
  }

  std::string dns_name = argv[1];
  std::string server = "127.0.0.1";
  int port = 53;

  if (argc > 2) {
    server = argv[2];
  }
  if (argc > 3) {
    port = atoi(argv[3]);
  }

  int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
  if (sockfd < 0) {
    perror("Socket creation failed");
    return 1;
  }

  struct sockaddr_in server_addr;
  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(port);

  if (inet_pton(AF_INET, server.c_str(), &server_addr.sin_addr) <= 0) {
    struct hostent* he = gethostbyname(server.c_str());
    if (he == NULL) {
      fprintf(stderr, "Failed to resolve server address\n");
      close(sockfd);
      return 1;
    }
    memcpy(&server_addr.sin_addr, he->h_addr_list[0], he->h_length);
  }

  unsigned char buffer[65536];
  struct DNS_HEADER* dns_header = (struct DNS_HEADER*)buffer;

  dns_header->id = htons(getpid());
  dns_header->qr = 0;
  dns_header->opcode = 0;
  dns_header->aa = 0;
  dns_header->tc = 0;
  dns_header->rd = 1;
  dns_header->ra = 0;
  dns_header->z = 0;
  dns_header->ad = 0;
  dns_header->cd = 0;
  dns_header->rcode = 0;
  dns_header->q_count = htons(1);
  dns_header->ans_count = 0;
  dns_header->auth_count = 0;
  dns_header->add_count = 0;

  unsigned char* qname = buffer + sizeof(struct DNS_HEADER);
  domain_to_dns_format(dns_name, qname);

  int qname_len = 0;
  while (qname[qname_len] != 0) {
    qname_len += qname[qname_len] + 1;
  }
  qname_len++;

  struct QUESTION* question = (struct QUESTION*)(qname + qname_len);
  question->qtype = htons(T_A);
  question->qclass = htons(1);

  int query_len =
      sizeof(struct DNS_HEADER) + qname_len + sizeof(struct QUESTION);

  if (sendto(sockfd, buffer, query_len, 0, (struct sockaddr*)&server_addr,
             sizeof(server_addr)) < 0) {
    perror("Sendto failed");
    close(sockfd);
    return 1;
  }

  struct timeval tv;
  tv.tv_sec = 5;
  tv.tv_usec = 0;
  setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));

  socklen_t server_len = sizeof(server_addr);
  int recv_len = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                          (struct sockaddr*)&server_addr, &server_len);
  if (recv_len < 0) {
    perror("Recvfrom failed or timeout");
    close(sockfd);
    return 1;
  }

  dns_header = (struct DNS_HEADER*)buffer;

  if (dns_header->rcode != 0) {
    printf("DNS query failed with error code: %d\n", dns_header->rcode);
    close(sockfd);
    return 1;
  }

  int ans_count = ntohs(dns_header->ans_count);
  if (ans_count == 0) {
    printf("No answers received\n");
    close(sockfd);
    return 1;
  }

  unsigned char* reader = buffer + sizeof(struct DNS_HEADER);
  int stop = 0;
  parse_dns_name(reader, buffer, &stop);
  reader += stop;
  reader += sizeof(struct QUESTION);

  printf("Name: %s\n", dns_name.c_str());
  for (int i = 0; i < ans_count; i++) {
    parse_dns_name(reader, buffer, &stop);
    reader += stop;

    struct R_DATA* rdata = (struct R_DATA*)reader;
    reader += sizeof(struct R_DATA);

    if (ntohs(rdata->type) == T_A) {
      unsigned char* ip = reader;
      printf("Address: %d.%d.%d.%d\n", ip[0], ip[1], ip[2], ip[3]);
    }

    reader += ntohs(rdata->data_len);
  }

  close(sockfd);
  return 0;
}