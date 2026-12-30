# The UE of an EAP-AKA' authentication for non-seamless WLAN offload (TS 33.501 Annex S, RFC 9048).
#
#   nswo.pl NETWORK-NAME IMSI <INPUT    INPUT is a line `K OPc`, in hex, and the EAP-Request of the
#                                       AUSF in base64. Out come the EAP-Response in base64 and the
#                                       MSK in hex, a line each.
#
# It fails when the network does not prove that it has the key. caller.sh keeps the output in
# the pod. The NF image has few Perl modules, so openssl does the cryptography.
use strict;
use warnings;
use IPC::Open2;

sub openssl { # INPUT ARGS...
    my $input = shift;
    my $pid = open2(my $from, my $to, 'openssl', @_);
    binmode $_ for $from, $to;
    print $to $input;
    close $to;
    local $/;
    my $output = <$from>;
    waitpid $pid, 0;
    die "openssl $_[0] failed\n" if $? || !length($output // '');
    return $output;
}
sub hmac_sha256 { # DATA KEY
    my ($data, $key) = @_;
    return openssl($data, qw(dgst -sha256 -binary -mac HMAC -macopt), 'hexkey:' . unpack 'H*', $key);
}
sub base64 { return openssl(shift, 'base64', '-A', @_) }

my ($network, $imsi) = @ARGV;
my ($k, $opc) = map { pack 'H*', $_ } split ' ', <STDIN>;
my $request = base64(<STDIN>, '-d');

sub aes { return openssl(shift, qw(enc -aes-128-ecb -nopad -K), unpack 'H*', $k) } # BLOCK

# The attributes of the request, each with its type and its length in words of 4 octets.
my %attribute;
for (my $at = 8; $at < length $request;) {
    my ($type, $words) = unpack 'CC', substr $request, $at, 2;
    die "a wrong attribute\n" unless $words;
    $attribute{$type} = substr $request, $at + 2, 4 * $words - 2;
    $at += 4 * $words;
}
my ($rand, $autn, $mac) = map { substr $attribute{$_} // die("no attribute $_\n"), 2, 16 } 1, 2, 11;

# Milenage (TS 35.206): f2, f3 and f4 differ in a rotation and a constant.
my $temp = aes($rand ^ $opc) ^ $opc;
my ($res, $ck, $ik) = map {
    my ($turn, $constant) = @$_;
    aes((substr($temp, $turn) . substr($temp, 0, $turn)) ^ ("\0" x 15 . chr $constant)) ^ $opc;
} [0, 1], [4, 2], [8, 4];
$res = substr $res, 8;

# TS 33.501 Annex A.3, then RFC 9048 section 3.3.
my $keys = hmac_sha256("\x20$network" . pack('n', length $network) . substr($autn, 0, 6) . "\0\x06", $ck . $ik);
my ($seed, $block, $stream) = ("EAP-AKA'$imsi", '', '');
$stream .= $block = hmac_sha256($block . $seed . chr $_, substr($keys, 16) . substr($keys, 0, 16)) for 1 .. 7;
my ($k_aut, $msk) = (substr($stream, 16, 32), substr($stream, 80, 64));

sub mac { return substr hmac_sha256(shift, $k_aut), 0, 16 }
(my $bare = $request) =~ s/\Q$mac\E/"\0" x 16/e;
die "the AT_MAC of the network is wrong\n" unless mac($bare) eq $mac;

my $answer = pack 'CCnCCn CCna* CCn', 2, unpack('xC', $request), 40, 50, 1, 0, 3, 3, 64, $res, 11, 5, 0;
print base64($answer . mac($answer . "\0" x 16)), "\n", unpack('H*', $msk), "\n";
