using System.Net;
using System.Net.Sockets;

namespace Ratewall.Core.Networking;

public readonly struct IpCidrPrefix : IEquatable<IpCidrPrefix>
{
    private readonly byte[] _maskedBytes;

    public AddressFamily AddressFamily { get; }
    public int PrefixLength { get; }

    private IpCidrPrefix(AddressFamily addressFamily, byte[] maskedBytes, int prefixLength)
    {
        AddressFamily = addressFamily;
        _maskedBytes = maskedBytes;
        PrefixLength = prefixLength;
    }

    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public static IpCidrPrefix Parse(string cidr)
    {
        if (!TryParse(cidr, out var prefix))
        {
            throw new FormatException($"Invalid IPv4/IPv6 CIDR prefix: '{cidr}'.");
        }

        return prefix;
    }

    public static bool TryParse(string? cidr, out IpCidrPrefix result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var trimmed = cidr.Trim();
        var slashIndex = trimmed.IndexOf('/');
        string ipPart;
        int? explicitPrefix = null;

        if (slashIndex >= 0)
        {
            if (trimmed.IndexOf('/', slashIndex + 1) >= 0)
            {
                return false;
            }

            ipPart = trimmed[..slashIndex];
            if (!int.TryParse(trimmed[(slashIndex + 1)..], out var parsedPrefix))
            {
                return false;
            }

            explicitPrefix = parsedPrefix;
        }
        else
        {
            ipPart = trimmed;
        }

        if (!IPAddress.TryParse(ipPart, out var rawIp))
        {
            return false;
        }

        var ip = Normalize(rawIp);
        var maxBits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (ip.AddressFamily != AddressFamily.InterNetwork && ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        var prefixLen = explicitPrefix ?? maxBits;
        if (prefixLen < 0 || prefixLen > maxBits)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        ApplyMask(bytes, prefixLen);
        result = new IpCidrPrefix(ip.AddressFamily, bytes, prefixLen);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        if (_maskedBytes is null)
        {
            return false;
        }

        var normalized = Normalize(address);
        if (normalized.AddressFamily != AddressFamily)
        {
            return false;
        }

        Span<byte> addrBytes = stackalloc byte[AddressFamily == AddressFamily.InterNetwork ? 4 : 16];
        if (!normalized.TryWriteBytes(addrBytes, out var written) || written != _maskedBytes.Length)
        {
            return false;
        }

        var fullBytes = PrefixLength / 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (addrBytes[i] != _maskedBytes[i])
            {
                return false;
            }
        }

        var remainingBits = PrefixLength % 8;
        if (remainingBits > 0)
        {
            var mask = (byte)(0xFF << (8 - remainingBits));
            if ((addrBytes[fullBytes] & mask) != _maskedBytes[fullBytes])
            {
                return false;
            }
        }

        return true;
    }

    public override string ToString()
    {
        if (_maskedBytes is null)
        {
            return string.Empty;
        }

        return $"{new IPAddress(_maskedBytes)}/{PrefixLength}";
    }

    public bool Equals(IpCidrPrefix other)
    {
        if (AddressFamily != other.AddressFamily || PrefixLength != other.PrefixLength)
        {
            return false;
        }

        if (_maskedBytes is null && other._maskedBytes is null)
        {
            return true;
        }

        if (_maskedBytes is null || other._maskedBytes is null)
        {
            return false;
        }

        return _maskedBytes.AsSpan().SequenceEqual(other._maskedBytes);
    }

    public override bool Equals(object? obj) => obj is IpCidrPrefix other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(AddressFamily);
        hash.Add(PrefixLength);
        if (_maskedBytes is not null)
        {
            foreach (var b in _maskedBytes)
            {
                hash.Add(b);
            }
        }

        return hash.ToHashCode();
    }

    private static void ApplyMask(byte[] bytes, int prefixLength)
    {
        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;

        if (remainingBits > 0 && fullBytes < bytes.Length)
        {
            var mask = (byte)(0xFF << (8 - remainingBits));
            bytes[fullBytes] &= mask;
            fullBytes++;
        }

        for (var i = fullBytes; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }
    }
}
