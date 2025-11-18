#include "dns_protocol.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>

std::string dns_name_to_string(unsigned char* reader, unsigned char* buffer) {
  std::string name;
  unsigned char* ptr = reader;
  bool first = true;

  if (*ptr == 0) {
    return ".";
  }

  while (*ptr != 0) {
    if (*ptr >= 192) {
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

  return name;
}

int calculate_domain_length(const std::string& domain) {
  if (domain == ".") return 1;

  int length = 0;
  int label_len = 0;

  for (char c : domain) {
    if (c == '.') {
      length += label_len + 1;
      label_len = 0;
    } else {
      label_len++;
    }
  }

  if (label_len > 0) {
    length += label_len + 1;
  }

  return length;
}

void build_dns_response(unsigned char* buffer, int query_len,
                        const std::string& domain, unsigned char* response,
                        int* response_len) {
  struct DNS_HEADER* query_header = (struct DNS_HEADER*)buffer;
  struct DNS_HEADER* response_header = (struct DNS_HEADER*)response;

  memcpy(response, buffer, sizeof(struct DNS_HEADER));

  response_header->qr = 1;
  response_header->aa = 1;
  response_header->ra = 0;
  response_header->rcode = 0;
  response_header->ans_count = htons(1);
  response_header->auth_count = 0;
  response_header->add_count = 0;

  unsigned char* qname_ptr = buffer + sizeof(struct DNS_HEADER);
  int qname_len = 0;
  while (qname_ptr[qname_len] != 0) {
    if (qname_ptr[qname_len] >= 192) {
      qname_len += 2;
      break;
    }
    qname_len += qname_ptr[qname_len] + 1;
  }
  if (qname_ptr[qname_len] == 0) qname_len++;

  int question_size = qname_len + sizeof(struct QUESTION);
  memcpy(response + sizeof(struct DNS_HEADER),
         buffer + sizeof(struct DNS_HEADER), question_size);

  unsigned char* answer_ptr =
      response + sizeof(struct DNS_HEADER) + question_size;

  *answer_ptr++ = 0xC0;
  *answer_ptr++ = 0x0C;

  unsigned short type = htons(T_A);
  memcpy(answer_ptr, &type, 2);
  answer_ptr += 2;

  unsigned short class_in = htons(1);
  memcpy(answer_ptr, &class_in, 2);
  answer_ptr += 2;

  unsigned int ttl = htonl(300);
  memcpy(answer_ptr, &ttl, 4);
  answer_ptr += 4;

  unsigned short data_len = htons(4);
  memcpy(answer_ptr, &data_len, 2);
  answer_ptr += 2;

  int domain_len = calculate_domain_length(domain);
  answer_ptr[0] = 0;
  answer_ptr[1] = 0;
  answer_ptr[2] = 0;
  answer_ptr[3] = domain_len;
  answer_ptr += 4;

  *response_len = answer_ptr - response;
  (void)query_len;
  (void)query_header;
}

int main(int argc, char* argv[]) {
  int port = 53;

  if (argc > 1) {
    port = atoi(argv[1]);
  }

  int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
  if (sockfd < 0) {
    perror("Socket creation failed");
    return 1;
  }

  int opt = 1;
  if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
    perror("Setsockopt failed");
    close(sockfd);
    return 1;
  }

  struct sockaddr_in server_addr;
  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = INADDR_ANY;
  server_addr.sin_port = htons(port);

  if (bind(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
    perror("Bind failed");
    close(sockfd);
    return 1;
  }

  printf("DNS Server started on port %d\n", port);

  unsigned char buffer[65536];
  unsigned char response[65536];

  while (1) {
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);

    int recv_len = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                            (struct sockaddr*)&client_addr, &client_len);
    if (recv_len < 0) {
      perror("Recvfrom failed");
      continue;
    }

    struct DNS_HEADER* dns_header = (struct DNS_HEADER*)buffer;

    if (dns_header->qr == 1) {
      continue;
    }

    unsigned char* qname = buffer + sizeof(struct DNS_HEADER);
    std::string domain = dns_name_to_string(qname, buffer);

    printf("Query for: %s (len=%zu)\n", domain.c_str(), domain.length());

    int response_len = 0;
    build_dns_response(buffer, recv_len, domain, response, &response_len);

    sendto(sockfd, response, response_len, 0, (struct sockaddr*)&client_addr,
           client_len);

    int domain_len = calculate_domain_length(domain);
    printf("Responded with IP: 0.0.0.%d\n", domain_len);
  }

  close(sockfd);
  return 0;
}