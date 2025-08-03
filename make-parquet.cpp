/*
g++ -std=c++17 make-parquet.cpp -o make-parquet -lpcap -larrow -lparquet -larrow_dataset

./make-parquet data/200702061400.pcap data/200702061400.parquet
./make-parquet data/200702071400.pcap data/200702071400.parquet
./make-parquet data/200702081400.pcap data/200702081400.parquet
./make-parquet data/200702091400.pcap data/200702091400.parquet
./make-parquet data/200702101400.pcap data/200702101400.parquet
./make-parquet data/200702111400.pcap data/200702111400.parquet
./make-parquet data/200702121400.pcap data/200702121400.parquet
./make-parquet data/200702131400.pcap data/200702131400.parquet
./make-parquet data/200702141400.pcap data/200702141400.parquet
./make-parquet data/200702151400.pcap data/200702151400.parquet
./make-parquet data/200702161400.pcap data/200702161400.parquet
./make-parquet data/200702171400.pcap data/200702171400.parquet
./make-parquet data/200702181400.pcap data/200702181400.parquet
./make-parquet data/200702191400.pcap data/200702191400.parquet
./make-parquet data/200702201400.pcap data/200702201400.parquet
./make-parquet data/200702211400.pcap data/200702211400.parquet
./make-parquet data/200702221400.pcap data/200702221400.parquet
./make-parquet data/200702231400.pcap data/200702231400.parquet
./make-parquet data/200702241400.pcap data/200702241400.parquet
./make-parquet data/200702251400.pcap data/200702251400.parquet
./make-parquet data/200702261400.pcap data/200702261400.parquet
./make-parquet data/200702271400.pcap data/200702271400.parquet
./make-parquet data/200702281400.pcap data/200702281400.parquet

*/
#include <pcap.h>
#include <iostream>
#include <vector>
#include <chrono>
#include <arrow/api.h>
#include <arrow/io/api.h>
#include <parquet/arrow/writer.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

using namespace std;

// Função utilitária para converter timestamps
double get_timestamp(const struct pcap_pkthdr* header) {
    return header->ts.tv_sec + header->ts.tv_usec / 1e6;
}

int main(int argc, char* argv[]) {
    // Verificar argumentos de entrada
    if (argc != 3) {
        cerr << "Uso: " << argv[0] << " <arquivo_entrada.pcap> <arquivo_saida.parquet>" << endl;
        return 1;
    }

    const char* input_filename = argv[1];
    const char* output_filename = argv[2];
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t* handle = pcap_open_offline(input_filename, errbuf);
    if (handle == nullptr) {
        cerr << "Erro ao abrir arquivo pcap: " << errbuf << endl;
        return 1;
    }

    const u_char* packet;
    struct pcap_pkthdr* header;

    // Vetores para as colunas do DataFrame
    vector<int64_t> packets;
    vector<double> timestamps;
    vector<string> src_ips;
    vector<string> dst_ips;
    vector<int64_t> protocols;
    vector<int64_t> sizes;
    vector<int64_t> src_ports;
    vector<int64_t> dst_ports;
    vector<string> types;

    int pkt_count = 0;
    while (pcap_next_ex(handle, &header, &packet) >= 0) {
        pkt_count++;
        // Análise do pacote IP
        const struct ip* ip_hdr = (struct ip*)(packet + 14); // +14 para pular header Ethernet

        string src_ip = inet_ntoa(ip_hdr->ip_src);
        string dst_ip = inet_ntoa(ip_hdr->ip_dst);
        int proto = ip_hdr->ip_p;

        int sport = 0, dport = 0;
        string type = "Outro";

        if (proto == IPPROTO_TCP) {
            const struct tcphdr* tcp_hdr = (struct tcphdr*)(packet + 14 + ip_hdr->ip_hl * 4);
            sport = ntohs(tcp_hdr->source);
            dport = ntohs(tcp_hdr->dest);
            type = "TCP";
        } else if (proto == IPPROTO_UDP) {
            const struct udphdr* udp_hdr = (struct udphdr*)(packet + 14 + ip_hdr->ip_hl * 4);
            sport = ntohs(udp_hdr->source);
            dport = ntohs(udp_hdr->dest);
            type = "UDP";
        }

        packets.push_back(pkt_count);
        timestamps.push_back(get_timestamp(header));
        src_ips.push_back(src_ip);
        dst_ips.push_back(dst_ip);
        protocols.push_back(proto);
        sizes.push_back(header->len);
        src_ports.push_back(sport);
        dst_ports.push_back(dport);
        types.push_back(type);
    }

    pcap_close(handle);

    // Criar tabelas Arrow
    arrow::MemoryPool* pool = arrow::default_memory_pool();
    std::shared_ptr<arrow::Int64Array> packet_arr;
    arrow::Int64Builder packet_builder(pool);
    packet_builder.AppendValues(packets);
    packet_builder.Finish(&packet_arr);

    std::shared_ptr<arrow::DoubleArray> timestamp_arr;
    arrow::DoubleBuilder timestamp_builder(pool);
    timestamp_builder.AppendValues(timestamps);
    timestamp_builder.Finish(&timestamp_arr);

    std::shared_ptr<arrow::StringArray> srcip_arr;
    arrow::StringBuilder srcip_builder(pool);
    srcip_builder.AppendValues(src_ips);
    srcip_builder.Finish(&srcip_arr);

    std::shared_ptr<arrow::StringArray> dstip_arr;
    arrow::StringBuilder dstip_builder(pool);
    dstip_builder.AppendValues(dst_ips);
    dstip_builder.Finish(&dstip_arr);

    std::shared_ptr<arrow::Int64Array> proto_arr;
    arrow::Int64Builder proto_builder(pool);
    proto_builder.AppendValues(protocols);
    proto_builder.Finish(&proto_arr);

    std::shared_ptr<arrow::Int64Array> size_arr;
    arrow::Int64Builder size_builder(pool);
    size_builder.AppendValues(sizes);
    size_builder.Finish(&size_arr);

    std::shared_ptr<arrow::Int64Array> sport_arr;
    arrow::Int64Builder sport_builder(pool);
    sport_builder.AppendValues(src_ports);
    sport_builder.Finish(&sport_arr);

    std::shared_ptr<arrow::Int64Array> dport_arr;
    arrow::Int64Builder dport_builder(pool);
    dport_builder.AppendValues(dst_ports);
    dport_builder.Finish(&dport_arr);

    std::shared_ptr<arrow::StringArray> type_arr;
    arrow::StringBuilder type_builder(pool);
    type_builder.AppendValues(types);
    type_builder.Finish(&type_arr);

    // Construir schema e table
    auto schema = arrow::schema({
        arrow::field("Packet", arrow::int64()),
        arrow::field("Timestamp", arrow::float64()),
        arrow::field("Source IP", arrow::utf8()),
        arrow::field("Destination IP", arrow::utf8()),
        arrow::field("Protocol", arrow::int64()),
        arrow::field("Size (bytes)", arrow::int64()),
        arrow::field("Source Port", arrow::int64()),
        arrow::field("Destination Port", arrow::int64()),
        arrow::field("Type", arrow::utf8())
    });

    auto table = arrow::Table::Make(schema, {packet_arr, timestamp_arr, srcip_arr, dstip_arr,
                                             proto_arr, size_arr, sport_arr, dport_arr, type_arr});

    // Salvar como .parquet
    std::shared_ptr<arrow::io::FileOutputStream> outfile;
    PARQUET_ASSIGN_OR_THROW(
        outfile,
        arrow::io::FileOutputStream::Open(output_filename)
    );

    PARQUET_THROW_NOT_OK(
        parquet::arrow::WriteTable(*table, arrow::default_memory_pool(), outfile, 1024)
    );

    cout << "Arquivo " << output_filename << " salvo com sucesso." << endl;

    return 0;
}