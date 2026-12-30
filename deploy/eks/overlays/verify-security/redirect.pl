#!/usr/bin/perl
# An NRF that answers every request with 307 to the same path at another one (TS 29.510
# §5.2.2.2.2): HTTP/2 over TLS, in the Perl and the OpenSSL of the NF images. openssl s_server is
# the TLS end of one connection, so there is one for each.
#   redirect.pl PORT CERTIFICATE KEY CA TARGET
# A line of the output is a request: its method and its path, when it names them as text that this
# script can read, or else `?`.
use strict;
use warnings;
use IO::Socket::INET;
use IPC::Open2;

my ($port, $cert, $key, $ca, $target) = @ARGV;
$| = 1;
$SIG{CHLD} = 'IGNORE';
$SIG{PIPE} = 'IGNORE';

# RFC 7541 Appendix B, as far as a path, a method and an authority have it: code => character.
my %code;
sub codes { my ($length, $first, $text) = @_;
    $code{ sprintf "%0${length}b", $first++ } = $_ for split //, $text;
}
codes(5, 0x0, '012aceiost');
codes(6, 0x14, ' %-./3456789=A_bdfghlmnpru');
codes(7, 0x5c, ':BCDEFGHIJKLMNOPQRSTUVWYjkqvwxyz');
codes(8, 0xf8, '&*,;XZ');
codes(10, 0x3f8, '!"()?');
sub text { my ($huffman, $data) = @_;
    return $data if !$huffman;
    my ($out, $bits) = ('', '');
    for (split //, unpack 'B*', $data) {
        $bits .= $_;
        if (defined $code{$bits}) { $out .= $code{$bits}; $bits = '' }
    }
    return $bits =~ /^1{0,7}$/ ? $out : undef;
}
my @static = (undef, [':authority', ''], [':method', 'GET'], [':method', 'POST'], [':path', '/']);

# HPACK (RFC 7541 §6): the headers of one block; $table is the dynamic table of the connection.
sub headers { my ($table, $block) = @_;
    my ($at, %seen) = (0);
    my $byte = sub { return ord substr $block, $at++, 1 };
    my $number = sub { my ($bits) = @_; # §5.1
        my $mask = (1 << $bits) - 1;
        my $n = $byte->() & $mask;
        return $n if $n < $mask;
        for (my $shift = 0;; $shift += 7) {
            my $b = $byte->();
            $n += ($b & 127) << $shift;
            return $n if $b < 128;
        }
    };
    my $string = sub {
        my $huffman = ord(substr $block, $at, 1) & 128;
        my $length = $number->(7);
        $at += $length;
        return text($huffman, substr $block, $at - $length, $length);
    };
    my $entry = sub { my ($n) = @_; return ($n > 61 ? $table->[$n - 62] : $static[$n]) // ['', ''] };
    while ($at < length $block) {
        my $first = ord substr $block, $at, 1;
        my $field;
        if ($first & 128) { $field = $entry->($number->(7)) }
        elsif (($first & 224) == 32) { $number->(5); next }
        else {
            my $kept = $first & 64;
            my $n = $number->($kept ? 6 : 4);
            my $name = $n ? $entry->($n)[0] : $string->();
            $field = [$name, $string->()];
            unshift @$table, $field if $kept;
        }
        $seen{ $field->[0] // '' } = $field->[1];
    }
    return \%seen;
}

sub frame { my ($type, $flags, $stream, $data) = @_;
    return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data;
}
sub field { my ($name, $value) = @_; # not indexed
    my ($rest, $octets) = (length $value, '');
    if ($rest >= 127) { # RFC 7541 §5.1
        ($rest, $octets) = ($rest - 127, chr 127);
        while ($rest > 127) { $octets .= chr($rest & 127 | 128); $rest >>= 7 }
    }
    return pack('C C/a', 0, $name) . $octets . chr($rest) . $value;
}

sub serve { my ($from, $to) = @_;
    my ($in, %block, @table) = ('');
    my $need = sub { while (length $in < $_[0]) { sysread $from, $in, 65536, length $in or exit 0 } };
    my $take = sub { $need->($_[0]); return substr $in, 0, $_[0], '' };
    my $answer = sub { my ($stream) = @_;
        my $h = headers(\@table, (delete $block{$stream})->{data});
        my ($method, $path) = ($h->{':method'} // '?', $h->{':path'} // '');
        print $path ? "$method $path\n" : "?\n";
        syswrite $to, frame(1, 5, $stream, field(':status', 307) . field('location', $target . $path));
    };
    $take->(24);
    syswrite $to, frame(4, 0, 0, '') . frame(8, 0, 0, pack 'N', 0x7FFF0000);
    while (1) {
        my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', $take->(9);
        my $data = $take->($high << 16 | $low);
        if ($type == 4 && !($flags & 1)) { syswrite $to, frame(4, 1, 0, '') }
        elsif ($type == 6 && !($flags & 1)) { syswrite $to, frame(6, 1, 0, $data) }
        elsif ($type == 1) { # its padding and its priority are no part of the block
            my $pad = $flags & 8 ? ord substr $data, 0, 1, '' : 0;
            substr $data, 0, 5, '' if $flags & 32;
            $block{$stream} = { data => substr($data, 0, length($data) - $pad), end => $flags & 1 };
        }
        elsif ($type == 9) { $block{$stream}{data} .= $data }
        next if !exists $block{$stream};
        $block{$stream}{whole} = 1 if ($type == 1 || $type == 9) && $flags & 4;
        $block{$stream}{end} = 1 if $type == 0 && $flags & 1;
        $answer->($stream) if $block{$stream}{whole} && $block{$stream}{end};
    }
}

my $listener = IO::Socket::INET->new(LocalPort => $port, Listen => 64, ReuseAddr => 1) or die "no listener on $port: $!\n";
print "listening\n";
my $inner = 20000;
while (my $client = $listener->accept) {
    $inner = $inner < 29999 ? $inner + 1 : 20000;
    next if fork;
    # The TLS end listens inside the pod, and the octets of the connection are passed to it.
    local $SIG{CHLD} = 'DEFAULT';
    my $pid = open2(my $from, my $to, 'openssl', 's_server', '-quiet', '-naccept', 1, '-accept', "127.0.0.1:$inner",
        '-alpn', 'h2', '-cert', $cert, '-key', $key, '-CAfile', $ca, '-verify', 3, '-verify_quiet', '-ign_eof');
    my $tls;
    for (1 .. 100) { $tls = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$inner") and last; select undef, undef, undef, 0.05 }
    exit 1 if !$tls;
    if (!fork) { serve($from, $to); exit 0 }
    close $_ for $from, $to;
    my %other = (fileno $client => [$client, $tls], fileno $tls => [$tls, $client]);
    while (1) {
        my $ready = '';
        vec($ready, $_, 1) = 1 for keys %other;
        select $ready, undef, undef, undef;
        for my $n (grep { vec $ready, $_, 1 } keys %other) {
            my ($one, $two) = @{ $other{$n} };
            if (!sysread $one, my $data, 65536) { kill 'TERM', $pid; exit 0 }
            else { syswrite $two, $data }
        }
    }
}
