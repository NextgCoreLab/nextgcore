#!/usr/bin/perl
# What the AMF asks an NF about the slices of a UE, run inside the pod of that NF as
# `perl - SECS <sbi.pl`. Core Perl only (perl-base). It reads the requests that come to port 7777
# over cleartext HTTP/2 and prints a line for two of them, with nothing else of a request:
#
#   select QUERY                      Nnssf_NSSelection_Get: the query, decoded
#   create {SNSSAI} {SNSSAI}|none     Nsmf_PDUSession_CreateSMContext: `sNssai` and `hplmnSnssai`
#
# A connection that was there before is not read, as its header table is not known: start this
# before the AMF. Needs NET_RAW.
use strict;
use warnings;
use POSIX ();

$| = 1;
my $secs = shift // die "usage: SECS\n";
sub now { return (POSIX::times())[0] / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } # seconds, by 1/100

# --- HPACK (RFC 7541) ----------------------------------------------------------------------------
my @STATIC = map { [split /=/, $_, 2] } split ' ', ':authority= :method=GET :method=POST :path=/ '
    . ':path=/index.html :scheme=http :scheme=https :status=200 :status=204 :status=206 :status=304 '
    . ':status=400 :status=404 :status=500 accept-charset= accept-encoding=gzip,deflate accept-language= '
    . 'accept-ranges= accept= access-control-allow-origin= age= allow= authorization= cache-control= '
    . 'content-disposition= content-encoding= content-language= content-length= content-location= '
    . 'content-range= content-type= cookie= date= etag= expect= expires= from= host= if-match= '
    . 'if-modified-since= if-none-match= if-range= if-unmodified-since= last-modified= link= location= '
    . 'max-forwards= proxy-authenticate= proxy-authorization= range= referer= refresh= retry-after= '
    . 'server= set-cookie= strict-transport-security= transfer-encoding= user-agent= vary= via= '
    . 'www-authenticate=';
# The Huffman code is canonical: the length of each symbol's code says it all.
my %HUFFMAN;
{
    my $lengths = 'mw|||||||x~||~||||||||~|||||||||fjjlmfhkjjhkhfffeeefffffffghofljmfgggggggggggggggggggggghghmsmnfoefefefffeggfffefgfeefgggggoknm|tvttvvvwvwwwwwxwxxvwxwwwwuvwvwwxvutvvwwuwvvxuvwwuuvuwvwwtvvvwvvwzztsvwvyzzz{{zxysuz{{z{xuuzz|{{{txtuvuuwvvyyxxzwz{zz{{{{{|{{{{{z';
    my ($code, $length) = (0, 0);
    for my $s (sort { substr($lengths, $a, 1) cmp substr($lengths, $b, 1) || $a <=> $b } 0 .. 255) {
        my $l = ord(substr $lengths, $s, 1) - 96;
        $code <<= $l - $length;
        $length = $l;
        $HUFFMAN{ sprintf "%0${l}b", $code++ } = chr $s;
    }
}
sub integer { # DATA PREFIX: the integer at the front of $$data, which it takes off
    my ($data, $prefix) = @_;
    my $max = 2**$prefix - 1;
    my $n = $max & ord substr $$data, 0, 1, '';
    return $n if $n < $max;
    for (my $shift = 0; ; $shift += 7) {
        my $b = ord substr $$data, 0, 1, '';
        $n += ($b & 127) << $shift;
        return $n unless $b & 128;
    }
}
sub literal {
    my ($data) = @_;
    my $huffman = 128 & ord $$data;
    my $s = substr $$data, 0, integer($data, 7), '';
    return $s unless $huffman;
    my ($out, $code) = ('', '');
    for (split //, unpack 'B*', $s) {
        $code .= $_;
        if (defined $HUFFMAN{$code}) { $out .= $HUFFMAN{$code}; $code = '' }
    }
    return $out;
}
sub headers { # CONNECTION BLOCK -> { name => value }
    my ($c, $block) = @_;
    my ($table, %h) = $c->{table} //= [];
    while (length $block) {
        my $b = ord $block;
        if ($b & 128) {
            my $n = integer(\$block, 7);
            my $f = $n <= 61 ? $STATIC[$n - 1] : $table->[$n - 62];
            $h{ $f->[0] } = $f->[1];
        }
        elsif (($b & 0xE0) == 0x20) { integer(\$block, 5) }
        else {
            my $keep = $b & 64;
            my $n = integer(\$block, $keep ? 6 : 4);
            my $name = !$n ? literal(\$block) : ($n <= 61 ? $STATIC[$n - 1] : $table->[$n - 62])->[0];
            my $value = literal(\$block);
            $h{$name} = $value;
            next unless $keep;
            unshift @$table, [$name, $value];
            my $size = 0;
            for my $i (0 .. $#$table) {
                $size += 32 + length($table->[$i][0]) + length $table->[$i][1];
                if ($size > 4096) { $#$table = $i - 1; last }
            }
        }
    }
    return \%h;
}
# --- HTTP/2 (RFC 9113) ---------------------------------------------------------------------------
sub request { # HEADERS BODY
    my ($h, $body) = @_;
    my ($path, $query) = split /\?/, $h->{':path'} // '', 2;
    if ($path =~ m{/nnssf-nsselection/v\d+/network-slice-information$}) {
        ($query //= '') =~ s/%([0-9A-Fa-f]{2})/chr hex $1/ge;
        print "select $query\n";
    }
    elsif (($h->{':method'} // '') eq 'POST' && $path =~ m{/nsmf-pdusession/v\d+/sm-contexts$}) {
        my @slice = map { $body =~ /"$_"\s*:\s*(\{[^{}]*\})/ ? $1 : 'none' } qw(sNssai hplmnSnssai);
        print "create @slice\n";
    }
}
sub frames { # CONNECTION: the frames that it has in full
    my ($c) = @_;
    if (!$c->{began}) {
        return if length $c->{data} < 24;
        $c->{began} = 1;
        substr $c->{data}, 0, 24, ''; # the preface
    }
    while (length $c->{data} >= 9) {
        my ($high, $low, $type, $flags, $id) = unpack 'CnCCN', $c->{data};
        my $n = $high << 16 | $low;
        last if length $c->{data} < 9 + $n;
        my $f = substr $c->{data}, 9, $n;
        substr $c->{data}, 0, 9 + $n, '';
        my $s = $c->{stream}{ $id & 0x7FFFFFFF } //= { block => '', body => '' };
        if ($type == 0 || $type == 1) { # DATA, HEADERS
            my $pad = $flags & 8 ? ord substr $f, 0, 1, '' : 0;
            substr $f, 0, 5, '' if $type == 1 && $flags & 32; # the priority
            $s->{ $type ? 'block' : 'body' } .= substr $f, 0, length($f) - $pad;
            $s->{ended} = 1 if $flags & 1;
        }
        elsif ($type == 9) { $s->{block} .= $f } # CONTINUATION
        else { next }
        $s->{headers} = headers($c, delete $s->{block}) if $type && $flags & 4;
        request(@{ delete $c->{stream}{ $id & 0x7FFFFFFF } }{qw(headers body)}) if $s->{ended} && $s->{headers};
    }
}

# --- TCP -----------------------------------------------------------------------------------------
my %connection;
sub segment { # FROM SEQ FLAGS DATA
    my ($from, $seq, $flags, $data) = @_;
    if ($flags & 2) { # SYN
        $connection{$from} = { next => ($seq + 1) & 0xFFFFFFFF, data => '', later => {} };
        return;
    }
    my $c = $connection{$from} or return;
    $c->{later}{$seq} = $data if length $data;
    my $more = 1;
    while ($more) { # what fits comes first, however it arrived
        $more = 0;
        for my $at (keys %{ $c->{later} }) {
            my $known = ($c->{next} - $at) & 0xFFFFFFFF;
            next if $known > 0x7FFFFFFF; # not its turn yet
            my $d = delete $c->{later}{$at};
            next if $known >= length $d;
            $c->{data} .= substr $d, $known;
            $c->{next} = ($at + length $d) & 0xFFFFFFFF;
            $more = 1;
        }
    }
    frames($c);
    delete $connection{$from} if $flags & 5; # FIN, RST
}

# AF_PACKET, SOCK_DGRAM, ETH_P_IP: the packets that come in.
socket(my $s, 17, 2, unpack 'S', pack 'n', 0x0800) or die "no packet socket: $!\n";
print "tapping\n";
my $end = now() + $secs;
while ((my $left = $end - now()) > 0) {
    vec(my $r = '', fileno $s, 1) = 1;
    next unless select $r, undef, undef, $left;
    my $from = recv $s, my $p, 65535, 0;
    next unless defined $from && length $p >= 40;
    my ($vihl, $len, $proto, $src) = unpack 'Cxnx5Cx2a4', $p;
    next unless $vihl >> 4 == 4 && $proto == 6;
    my $tcp = substr $p, 4 * ($vihl & 15), $len - 4 * ($vihl & 15);
    my ($sport, $dport, $seq, undef, $offset, $flags) = unpack 'nnNNCC', $tcp;
    segment(unpack('H*', $src) . ":$sport", $seq, $flags, substr $tcp, 4 * ($offset >> 4)) if $dport == 7777;
}
