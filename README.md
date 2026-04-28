тестовый код написанный 2 нейронками и мной не много открытый код 
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include "WinDivert.h"

#pragma comment(lib, "ws2_32.lib")

int main() {
    SetConsoleOutputCP(65001);
    srand((unsigned int)time(NULL));
    
    // Фильтр для YouTube, Discord и HTTP
    const char *filter = "outbound and (tcp.DstPort == 443 or tcp.DstPort == 80 or udp.DstPort == 443 or (udp.DstPort >= 50000 and udp.DstPort <= 65535))";

    HANDLE handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        printf("Ошибка: Запусти от Админа!\n");
        return 1;
    }

    printf("--- [MODE: TCP DISORDER + UDP OOB] ---\n");

    WINDIVERT_ADDRESS addr;
    char packet[65535];
    UINT packetLen;
    PWINDIVERT_IPHDR ip;
    PWINDIVERT_TCPHDR tcp;
    PWINDIVERT_UDPHDR udp;
    PVOID payload;
    UINT payloadLen;

    while (1) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packetLen, &addr)) continue;

        if (WinDivertHelperParsePacket(packet, packetLen, &ip, NULL, NULL, NULL, NULL, &tcp, &udp, &payload, &payloadLen, NULL, NULL)) {
            
            UINT hdr_size = (UINT)((char*)payload - packet);

            // TCP: Метод нарушения порядка (Disorder)
            if (tcp && payloadLen > 10) {
                printf("[TCP] Disorder Split: %d байт\n", payloadLen);
                
                // 1. Отправляем ВТОРУЮ часть пакета (все кроме первых 5 байт)
                char p2[65535];
                UINT p2_payload_len = payloadLen - 5;
                UINT p2_len = hdr_size + p2_payload_len;
                memcpy(p2, packet, hdr_size);
                memcpy(p2 + hdr_size, (char*)payload + 5, p2_payload_len);
                
                PWINDIVERT_IPHDR ip2 = (PWINDIVERT_IPHDR)p2;
                PWINDIVERT_TCPHDR tcp2 = (PWINDIVERT_TCPHDR)(p2 + (ip2->HdrLength * 4));
                ip2->Length = htons(p2_len);
                tcp2->SeqNum = htonl(ntohl(tcp->SeqNum) + 5); // Сдвиг на 5 байт вперед
                
                WinDivertHelperCalcChecksums(p2, p2_len, &addr, 0);
                WinDivertSend(handle, p2, p2_len, NULL, &addr);

                // 2. Отправляем ПЕРВУЮ часть (первые 5 байт)
                char p1[1500];
                UINT p1_len = hdr_size + 5;
                memcpy(p1, packet, p1_len);
                ((PWINDIVERT_IPHDR)p1)->Length = htons(p1_len);
                // SeqNum здесь оригинальный, поэтому не меняем
                
                WinDivertHelperCalcChecksums(p1, p1_len, &addr, 0);
                WinDivertSend(handle, p1, p1_len, NULL, &addr);

                continue; 
            }

            // UDP: Метод инверсии чексуммы (для Discord)
            if (udp && payloadLen > 0) {
                // Шлем фейк с неправильной контрольной суммой
                // DPI может принять его за настоящий, а сервер — отбросит.
                char f_udp[1500];
                memcpy(f_udp, packet, packetLen);
                PWINDIVERT_IPHDR f_ip = (PWINDIVERT_IPHDR)f_udp;
                PWINDIVERT_UDPHDR f_u = (PWINDIVERT_UDPHDR)(f_udp + (f_ip->HdrLength * 4));
                
                f_ip->TTL = 4; // Малый TTL
                WinDivertHelperCalcChecksums(f_udp, packetLen, &addr, 0);
                f_u->Checksum = ~f_u->Checksum; // Инвертируем чексумму
                
                WinDivertSend(handle, f_udp, packetLen, NULL, &addr);
            }
        }
        WinDivertSend(handle, packet, packetLen, NULL, &addr);
    }
    return 0;
}
