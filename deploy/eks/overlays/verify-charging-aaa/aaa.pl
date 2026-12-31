#!/usr/bin/perl
# The DN-AAA server of verify-charging-aaa: RADIUS (RFC 2865, RFC 3579, RFC 5176) for one user with
# EAP-MD5, on UDP port 1812. Core Perl only (perl-base), which has no MD5, so that is here too.
#
# The Secret verify-dn-aaa, mounted at /secret, has the files `shared` (with the SMF), `identity`
# and `password`. /tmp/plan is one line of words, which scenario.sh writes:
#   silent                  no answer to an Access-Request
#   ambr=UP,DOWN            in the Access-Accept: a 3GPP-Session-AMBR-v2 in Mbps,
#   address=A route=PREFIX  a Framed-IP-Address, and a Framed-Route
#   disconnect, coa=UP,DOWN sends a Disconnect-Request or a CoA-Request for the session that was
#                           accepted last, once; with `forged`, made with another secret
#
# It prints a line for each thing that happens, and never the identity, the password, the secret or
# what EAP carries:
#   identity|md5|nak user=known|unknown dnn=NAME                     an Access-Request
#   challenge / accept / reject / unanswered / dropped               what it does with it
#   disconnect|coa answer=ack|nak:CAUSE|none
use strict;
use warnings;
use Socket;
use IO::Socket::INET;

# --- MD5 (RFC 1321) and HMAC-MD5 (RFC 2104) ---------------------------------------------------
my @K = map { int(abs(sin($_)) * 2**32) } 1 .. 64;
my @TURN = ((7, 12, 17, 22) x 4, (5, 9, 14, 20) x 4, (4, 11, 16, 23) x 4, (6, 10, 15, 21) x 4);
my $ALL = 0xFFFFFFFF;
sub md5 {
    my $m = join '', @_;
    my @h = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476);
    my $bits = 8 * length $m;
    $m .= "\x80" . "\0" x ((55 - length $m) % 64) . pack 'VV', $bits & $ALL, $bits >> 32;
    for my $block (unpack '(a64)*', $m) {
        my @w = unpack 'V16', $block;
        my ($a, $b, $c, $d) = @h;
        for my $i (0 .. 63) {
            my ($f, $g) = $i < 16 ? (($b & $c) | (~$b & $d), $i) : $i < 32 ? (($d & $b) | (~$d & $c), (5 * $i + 1) % 16)
                : $i < 48 ? ($b ^ $c ^ $d, (3 * $i + 5) % 16) : ($c ^ ($b | (~$d & $ALL)), 7 * $i % 16);
            my $x = (($f & $ALL) + $a + $K[$i] + $w[$g]) & $ALL;
            ($a, $d, $c, $b) = ($d, $c, $b, ($b + ((($x << $TURN[$i]) & $ALL) | ($x >> (32 - $TURN[$i])))) & $ALL);
        }
        @h = map { $_ & $ALL } $h[0] + $a, $h[1] + $b, $h[2] + $c, $h[3] + $d;
    }
    return pack 'V4', @h;
}
sub hmac {
    my ($key, $text) = @_;
    $key = md5($key) if length $key > 64;
    $key .= "\0" x (64 - length $key);
    return md5($key ^ ("\x5C" x 64), md5($key ^ ("\x36" x 64), $text));
}

# --- RADIUS -----------------------------------------------------------------------------------
sub attribute { my ($type, $value) = @_; return pack('CC', $type, 2 + length $value) . $value }
sub of_3gpp { my ($type, $value) = @_; return attribute(26, pack('N', 10415) . attribute($type, $value)) }
sub ambr { # UP,DOWN in Mbps
    return of_3gpp(116, "\x03" . join '', map { pack 'n/a*', "$_ Mbps" } split /,/, $_[0]);
}
sub read_attributes { # PACKET -> { TYPE => value }; of an EAP-Message the parts are put together
    my ($packet) = @_;
    my %of;
    for (my $at = 20; $at + 2 <= length $packet;) {
        my ($type, $length) = unpack 'CC', substr $packet, $at, 2;
        return if $length < 2 || $at + $length > length $packet;
        $of{$type} = ($type == 79 ? $of{79} // '' : '') . substr $packet, $at + 2, $length - 2;
        $of{at} = $at + 2 if $type == 80;
        $at += $length;
    }
    return \%of;
}
# A packet with a Message-Authenticator at its first place. $of is the authenticator that both
# proofs are made over: that of the request for an answer, zeros for a request of a server.
sub signed {
    my ($code, $id, $of, $secret, @attributes) = @_;
    my $rest = join '', @attributes;
    my $head = pack 'CCn', $code, $id, 38 + length $rest;
    my $mac = hmac($secret, $head . $of . attribute(80, "\0" x 16) . $rest);
    $rest = attribute(80, $mac) . $rest;
    return $head . md5($head, $of, $rest, $secret) . $rest;
}
sub is_proven { # PACKET ATTRIBUTES AUTHENTICATOR SECRET: by its Message-Authenticator
    my ($packet, $has, $authenticator, $secret) = @_;
    return unless $has->{at} && length $has->{80} == 16;
    substr $packet, 4, 16, $authenticator;
    substr $packet, $has->{at}, 16, "\0" x 16;
    return hmac($secret, $packet) eq $has->{80};
}

# --- the server -------------------------------------------------------------------------------
sub show { print join(' ', @_), "\n" }
sub file {
    open my $f, '<', ($ENV{AAA_SECRETS} // '/secret') . "/$_[0]" or die "no $_[0]: $!\n";
    my $text = do { local $/; <$f> };
    $text =~ s/[\r\n]+\z//;
    return $text;
}
sub random { open my $f, '<', '/dev/urandom' or die; read $f, my $r, $_[0]; return $r }

my ($shared, $identity, $password, %plan, %challenge, %answered, $session);
sub answer { # an Access-Request: the packet for it, if any
    my ($packet) = @_;
    my ($code, $id, $length) = unpack 'CCn', $packet;
    return unless ($code // 0) == 1 && $length >= 20 && $length <= length $packet;
    $packet = substr $packet, 0, $length;
    my ($has, $authenticator) = (read_attributes($packet), substr $packet, 4, 16);
    if (!$has || !is_proven($packet, $has, $authenticator, $shared)) { show('dropped'); return }
    return $answered{$authenticator} if $answered{$authenticator};
    my ($response, $eap_id, undef, $kind, $data) = unpack 'CCnCa*', $has->{79} // '';
    $kind //= 0;
    show({ 1 => 'identity', 3 => 'nak', 4 => 'md5' }->{$kind} // 'other', 'user=' . (($has->{1} // '') eq $identity ? 'known' : 'unknown'),
        'dnn=' . ($has->{30} // '-'));
    if ($plan{silent}) { show('unanswered'); return }
    my $answer = sub { my ($code, $eap, @more) = @_;
        return $answered{$authenticator} = signed($code, $id, $authenticator, $shared, attribute(79, $eap), @more) };
    if ($kind == 1 && $data eq ($has->{1} // '')) {
        my ($state, $challenge) = (random(8), random(16));
        $eap_id = ($eap_id + 1) % 256;
        $challenge{$state} = [$eap_id, $challenge];
        show('challenge');
        return $answer->(11, pack('CCnCC', 1, $eap_id, 22, 4, 16) . $challenge, attribute(24, $state));
    }
    my $asked = delete $challenge{ $has->{24} // '' };
    my $is_right = $kind == 4 && $asked && $asked->[0] == $eap_id && ($has->{1} // '') eq $identity
        && $data eq "\x10" . md5(chr $eap_id, $password, $asked->[1]);
    if (!$is_right) { show('reject'); return $answer->(3, pack 'CCn', 4, $eap_id, 4) }
    $session = $has->{44};
    show('accept');
    return $answer->(2, pack('CCn', 3, $eap_id, 4), $plan{ambr} ? ambr($plan{ambr}) : (),
        $plan{address} ? attribute(8, inet_aton $plan{address}) : (), $plan{route} ? attribute(22, "$plan{route} 0.0.0.0 1") : ());
}
sub ask { # SOCKET SMF: what the plan asks of the session
    my ($socket, $smf) = @_;
    my ($what, $code) = $plan{coa} ? ('coa', 43) : ('disconnect', 40);
    my $secret = $plan{forged} ? "$shared-" : $shared;
    my $id = ord random(1);
    my $packet = signed($code, $id, "\0" x 16, $secret, attribute(44, $session // '-'), attribute(55, pack 'N', time), $plan{coa} ? ambr($plan{coa}) : ());
    send $socket, $packet, 0, pack_sockaddr_in($ENV{VERIFY_AAA_SMF_PORT} // 3799, $smf);
    my ($said, $end) = ('none', time + 4);
    while ((my $left = $end - time) > 0) {
        vec(my $r = '', fileno $socket, 1) = 1;
        next unless 0 < select $r, undef, undef, $left;
        next unless defined recv $socket, my $a, 4096, 0;
        my ($got, $of, $length) = unpack 'CCn', $a;
        next unless ($got // 0) > $code && $got <= $code + 2 && $of == $id && $length == length $a;
        my $has = read_attributes($a) or next;
        next unless is_proven($a, $has, substr($packet, 4, 16), $secret);
        $said = $got == $code + 1 ? 'ack' : 'nak:' . unpack 'N', $has->{101} // "\0" x 4;
        last;
    }
    show($what, "answer=$said");
}
sub run {
    $| = 1;
    ($shared, $identity, $password) = map { file($_) } qw(shared identity password);
    my $socket = IO::Socket::INET->new(Proto => 'udp', LocalPort => $ENV{VERIFY_AAA_PORT} // 1812) or die "no port: $!\n";
    show('ready');
    my ($known, $smf) = ('', undef);
    while (1) {
        if (open my $f, '<', $ENV{AAA_PLAN} // '/tmp/plan') {
            my $text = <$f> // '';
            if ($text =~ /\n\z/ && $text ne $known) {
                $known = $text;
                %plan = map { /(.*?)=(.*)/ ? ($1, $2) : ($_, 1) } split ' ', $text;
                ask($socket, $smf) if $smf && ($plan{disconnect} || $plan{coa});
            }
        }
        vec(my $r = '', fileno $socket, 1) = 1;
        next unless 0 < select $r, undef, undef, 0.2;
        defined(my $from = recv $socket, my $packet, 4096, 0) or next;
        my $answer = answer($packet) // next;
        send $socket, $answer, 0, $from;
        (undef, $smf) = unpack_sockaddr_in($from);
    }
}
run() unless caller;
1;
