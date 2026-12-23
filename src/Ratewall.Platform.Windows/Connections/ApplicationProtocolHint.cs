namespace Ratewall.Platform.Windows.Connections;

public static class ApplicationProtocolHint
{
    public static string Classify(string transport, int localPort, int remotePort)
    {
        var isTcp = string.Equals(transport, "TCP", StringComparison.OrdinalIgnoreCase);
        var isUdp = string.Equals(transport, "UDP", StringComparison.OrdinalIgnoreCase);

        if (isUdp)
        {
            if (remotePort is 67 or 68 or 546 or 547 || localPort is 67 or 68 or 546 or 547)
                return "DHCP";
            if (remotePort == 5353 || localPort == 5353)
                return "mDNS";
            if (remotePort == 53 || localPort == 53)
                return "DNS";
            if (remotePort is 443 or 8443)
                return "QUIC";
            if (remotePort == 123 || localPort == 123)
                return "NTP";
            return "UDP";
        }

        if (isTcp)
        {
            if (remotePort == 53 || localPort == 53)
                return "DNS";
            if (remotePort == 853 || localPort == 853)
                return "DoT";
            if (remotePort is 443 or 8443)
                return "TLS";
            if (remotePort is 80 or 8080)
                return "HTTP";
            if (remotePort == 22 || localPort == 22)
                return "SSH";
            return "TCP";
        }

        return transport;
    }
}
