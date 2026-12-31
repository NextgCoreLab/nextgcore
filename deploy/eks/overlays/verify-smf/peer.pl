#!/usr/bin/perl
# Everything around one SMF, for verify-smf: the AMF with its UEs and gNB, the PCF, the UDM, an
# event consumer and two UPFs, on the loopback of one pod. It starts the SMF of the image itself,
# with the settings of each case, and can kill it. Core Perl only (perl-base), so it runs in the
# stock SMF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   smf=PATH           the SMF (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration, log and state file (/tmp/verify-smf)
#   state=PATH         the state file of the case state-file (DIR/smf-state.json)
#   sessions=N,N       how many sessions that case measures with (1000,10000)
#   old=PATH           a state file of an older SMF, for state-volume (/verify/old-state.json)
#   sbi=, pfcp=, metrics=PORT       of the SMF (7777, 8805, 9090)
#   upf=PORT           of the UPF psa (one that is free; 8806 in the state-volume cases, whose UPF outlives a pod)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the SMF does not start or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (smf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-smf', sessions => '1000,10000',
    old => '/verify/old-state.json', sbi => 7777, pfcp => 8805, metrics => 9090, upf => 0,
    map { split /=/, $_, 2 } @rest);
$arg{state} //= "$arg{dir}/smf-state.json";

# perl-base has no Time::HiRes, so on Linux it is a system call.
my $clock_gettime = { 'Linux x86_64' => 228, 'Linux aarch64' => 113 }->{ join ' ', (POSIX::uname())[0, 4] };
require Time::HiRes unless $clock_gettime;
sub now() { # seconds, as a fraction
    return Time::HiRes::time() unless $clock_gettime;
    my $t = "\0" x 16;
    syscall $clock_gettime, 0, $t;
    my ($secs, $nanos) = unpack 'qq', $t;
    return $secs + $nanos / 1e9;
}

my $smf; # its process ID
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; if ($smf) { kill KILL => $smf; waitpid $smf, 0 } $? = $rc }

# --- JSON (RFC 8259), what the SMF sends ----------------------------------------------------------
sub json {
    my ($text) = @_;
    my $v = eval { local $_ = $text // ''; pos = 0; value() };
    return $v;
}
sub string {
    /\G"((?:[^"\\]|\\.)*)"/gc or die 'no string';
    my $s = $1;
    $s =~ s{\\(u(....)|.)}{ defined $2 ? chr hex $2 : { n => "\n", t => "\t", r => "\r", b => "\b", f => "\f" }->{$1} // $1 }ge;
    return $s;
}
sub value {
    /\G\s+/gc;
    if (/\G\{\s*/gc) {
        my %o;
        until (/\G\s*\}/gc) { my $k = string(); /\G\s*:/gc or die; $o{$k} = value(); /\G\s*,\s*/gc }
        return \%o;
    }
    if (/\G\[\s*/gc) {
        my @a;
        until (/\G\s*\]/gc) { push @a, value(); /\G\s*,\s*/gc }
        return \@a;
    }
    return string() if /\G(?=")/gc;
    return $1 if /\G(-?\d[\d.eE+-]*)/gc;
    return { true => 1, false => 0, null => undef }->{$1} if /\G(true|false|null)/gc;
    die 'no JSON';
}
sub text { # a Perl value as JSON; \N makes a number or a literal of a string
    my ($v) = @_;
    return '{' . join(',', map { text($_) . ':' . text($v->{$_}) } sort keys %$v) . '}' if ref $v eq 'HASH';
    return '[' . join(',', map { text($_) } @$v) . ']' if ref $v eq 'ARRAY';
    return $$v if ref $v;
    return 'null' unless defined $v;
    return $v =~ /^-?\d{1,9}$/ ? $v : "\"$v\"";
}

# --- HTTP/2 (RFC 9113) with HPACK (RFC 7541), over cleartext with prior knowledge -----------------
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
sub block { # headers, as literals
    my $b = '';
    while (my ($k, $v) = splice @_, 0, 2) {
        $b .= "\0" . chr(length $k) . $k . (length $v < 127 ? chr length $v : "\x7F" . chr(128 | (length($v) - 127) & 127) . chr((length($v) - 127) >> 7)) . $v;
    }
    return $b;
}
sub frame { my ($type, $flags, $stream, $data) = @_; return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data }
# No more frames than 16384 octets, and windows that never close.
my $OPEN = frame(4, 0, 0, pack 'nN', 4, 0x7FFFFFFF) . frame(8, 0, 0, pack 'N', 0x7FFF0000);
sub message { my ($stream, $body, @headers) = @_;
    return frame(1, 4, $stream, block(@headers)) . join '', map { frame(0, 0, $stream, $_) } ($body =~ /(.{1,16000})/gs);
}

my (%listener, %connection, %upf_of, %n3_of); # by file number
my %role; # NAME => { port, answer => sub (REQUEST) -> [STATUS, BODY, HEADERS...] or undef, no answer }
my @seen; # the requests of the SMF: { role, at, method, path, json, part }
sub seen { my ($role, $path, $since) = @_;
    return grep { $_->{role} eq $role && $_->{at} >= ($since // 0) && $_->{path} =~ $path } @seen;
}

sub role {
    my ($name, $answer) = @_;
    if (!$role{$name}) {
        my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', ReuseAddr => 1, Listen => 256, Proto => 'tcp') || stop("no listener: $!");
        $role{$name} = { name => $name, port => $s->sockport, socket => $s };
        $listener{ fileno $s } = $role{$name};
    }
    $role{$name}{answer} = $answer;
}
sub gone { my ($name) = @_; # nothing listens at its address any more
    my $r = $role{$name};
    delete $listener{ fileno $r->{socket} };
    close $r->{socket};
    hang_up($_) for grep { ($_->{role} // 0) == $r } values %connection;
}
sub back { my ($name) = @_;
    my $r = $role{$name};
    $r->{socket} = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $r->{port}, ReuseAddr => 1, Listen => 256, Proto => 'tcp') || stop("no listener: $!");
    $listener{ fileno $r->{socket} } = $r;
}
sub at { return "http://127.0.0.1:$role{$_[0]}{port}" }

sub parts { # HEADERS BODY -> the JSON, and { Content-ID => data }
    my ($h, $body) = @_;
    my ($type) = $h->{'content-type'} // '';
    return (json($body), {}) unless $type =~ /^multipart.*boundary="?([^";]+)/i;
    my ($json, %part);
    for (split /(?:^|\r\n)--\Q$1\E(?:--)?(?:\r\n|$)/, $body) {
        my ($head, $data) = split /\r\n\r\n/, $_, 2;
        next unless defined $data;
        if ($head =~ /^content-id:\s*<?([^\s>]+)/im) { $part{$1} = $data }
        $json //= json($data) if $head =~ /^content-type:\s*application\/(?:\S+\+)?json/im;
    }
    return ($json, \%part);
}

sub respond { my ($c, $stream, $status, $body, @headers) = @_;
    return unless $connection{ fileno $c->{socket} // -1 }; # the SMF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the SMF, or the answer to one of ours
    my ($c, $stream) = @_;
    my $s = delete $c->{stream}{$stream};
    my ($json, $part) = parts($s->{headers}, $s->{body});
    if ($c->{call}) {
        @{ $c->{call} }{qw(status json part headers done)} = ($s->{headers}{':status'}, $json, $part, $s->{headers}, now);
        return hang_up($c);
    }
    my $r = { role => $c->{role}{name}, at => now, method => $s->{headers}{':method'},
        path => $s->{headers}{':path'}, json => $json, part => $part, c => $c, stream => $stream };
    push @seen, $r;
    my $answer = $c->{role}{answer}->($r);
    respond($c, $stream, @$answer) if $answer;
}

sub hang_up { my ($c) = @_; delete $connection{ fileno $c->{socket} }; close $c->{socket} }

sub on_tcp {
    my ($c) = @_;
    my $n = sysread $c->{socket}, $c->{in}, 65536, length $c->{in};
    if (!$n) {
        $c->{call}{done} //= now if $c->{call};
        return hang_up($c);
    }
    if ($c->{role} && !$c->{greeted}) {
        return if length $c->{in} < 24;
        substr $c->{in}, 0, 24, '';
        $c->{greeted} = 1;
        syswrite $c->{socket}, $OPEN;
    }
    while (length $c->{in} >= 9) {
        my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', $c->{in};
        my $length = $high << 16 | $low;
        last if length $c->{in} < 9 + $length;
        my $data = substr $c->{in}, 9, $length;
        substr $c->{in}, 0, 9 + $length, '';
        if ($type == 4 && !($flags & 1)) { syswrite $c->{socket}, frame(4, 1, 0, '') }
        elsif ($type == 6 && !($flags & 1)) { syswrite $c->{socket}, frame(6, 1, 0, $data) }
        elsif ($type == 3) { delete $c->{stream}{$stream} }
        elsif ($type == 0 || $type == 1 || $type == 9) {
            my $s = $c->{stream}{$stream} //= { body => '', block => '' };
            if ($type != 9 && $flags & 8) { my $pad = ord substr $data, 0, 1, ''; substr $data, -$pad, $pad, '' if $pad }
            substr $data, 0, 5, '' if $type == 1 && $flags & 0x20;
            if ($type) {
                $s->{block} .= $data;
                $s->{end} = $flags & 1 if $type == 1;
                next unless $flags & 4;
                $s->{headers} = { %{ $s->{headers} || {} }, %{ headers($c, $s->{block}) } };
                $s->{block} = '';
            }
            else { $s->{body} .= $data; $s->{end} = $flags & 1 }
            if ($s->{end}) { complete($c, $stream); return unless $connection{ fileno $c->{socket} // -1 } }
        }
    }
}

my ($SBI, $METRICS) = @arg{qw(sbi metrics)};
sub call { # METHOD PATH BODY PARTS -> the call; `answer` waits for it
    my ($method, $path, $body, %part) = @_;
    $path = $1 if $path =~ m{^http://[^/]+(/.*)};
    my $type = 'application/json';
    $body = defined $body ? text($body) : '';
    if (%part) {
        $type = 'multipart/related; boundary=verify';
        $body = join "\r\n", '--verify', 'Content-Type: application/json', '', $body,
            (map { my $kind = $_ eq 'n1SmMsg' ? '5gnas' : 'ngap';
                ('--verify', "Content-Type: application/vnd.3gpp.$kind", "Content-Id: $_", '', $part{$_}) } sort keys %part),
            "--verify--\r\n";
    }
    my $call = { at => now };
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI, Proto => 'tcp') or return { %$call, done => now };
    my $c = $connection{ fileno $s } = { socket => $s, in => '', call => $call };
    my $out = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . $OPEN . message(1, $body, ':method', $method, ':scheme', 'http',
        ':path', $path, ':authority', "127.0.0.1:$SBI", length $body ? ('content-type', $type, 'content-length', length $body) : ());
    syswrite $s, $out . frame(0, 1, 1, '');
    return $call;
}
sub answer { my ($call, $secs) = @_; run($secs // 30, sub { $call->{done} }); $call->{status} //= 'none'; return $call }
sub ask { return answer(call(@_)) }

sub metric { my ($series) = @_; # its value, or none
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $METRICS, Timeout => 3) or return 'none';
    print $s "GET /metrics HTTP/1.0\r\nHost: smf\r\n\r\n";
    local $/;
    my $text = <$s> // '';
    return $text =~ /^\Q$series\E (\S+)$/m ? $1 : 'none';
}

# --- PFCP (TS 29.244): the UPFs -------------------------------------------------------------------
sub ie { my ($t, @v) = @_; my $v = join '', @v; return pack('nn', $t, length $v) . $v }
sub ies { # -> { type => [value, ...] }
    my ($d) = @_;
    my ($at, %ie) = 0;
    while ($at + 4 <= length $d) {
        my ($t, $l) = unpack "x${at}nn", $d;
        push @{ $ie{$t} }, substr $d, $at + 4, $l;
        $at += 4 + $l;
    }
    return \%ie;
}
sub pfcp {
    my ($type, $seid, $n, $body) = @_;
    my $rest = (defined $seid ? pack 'Q>', $seid : '') . pack('N', $n << 8) . $body;
    return pack('CCn', defined $seid ? 0x21 : 0x20, $type, length $rest) . $rest;
}
# A UPF: `deaf` drops every request, `drop` those of its types, and `mute` handles those of its
# types without an answer. It `refuse_new` sessions with that cause, those with a framed route if it
# `has_route`, and `frames` says that it forwards
# those of Ethernet (MACD). {session}{UP SEID} = { cp, ue, prefix, qer => {ID => {gate, mbr}}, far => {ID => {action, peer, to}},
# far_of => {PDR ID => FAR ID}, routes => {PDR ID => [the texts]} }.
my %upf;
my ($next_seid, $next_teid, $next_seq) = (0x5000, 0x100, 1);
sub upf { my ($name, $address, $port) = @_;
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port // 0, Proto => 'udp') || stop("no socket: $!");
    $upf{$name} = { socket => $s, port => $s->sockport, node => inet_aton($address), mute => {}, session => {},
        started => pack('N', now + 2208988800), log => [] };
    $upf_of{ fileno $s } = $upf{$name};
}
# Its GTP-U (TS 29.281) at an address of its own, for the SMF has port 2152 at 127.0.0.1. It takes
# what comes for a TEID it gave, and sends on what its FAR has for the SMF, unless it `loses` that.
sub n3 { my ($u, $address) = @_;
    my $s = IO::Socket::INET->new(LocalAddr => $address, LocalPort => 2152, Proto => 'udp') || stop("no GTP-U: $!");
    @$u{qw(n3 gtpu)} = (inet_aton($address), $s);
    $n3_of{ fileno $s } = $u;
}
sub g_pdu { my ($u, $peer, $packet) = @_; # PEER as in a FAR
    my ($teid, $address) = split /:/, $peer;
    $u->{gtpu}->send(pack('CCnN', 0x30, 255, length $packet, $teid) . $packet, 0, scalar sockaddr_in(2152, inet_aton($address)));
}
sub on_n3 {
    my ($u) = @_;
    return unless defined recv $u->{gtpu}, my $p, 65535, 0;
    return unless length $p > 8 && (unpack 'xC', $p) == 255 && ord($p) == 0x30;
    my ($s, $pdr) = @{ $u->{in}{ unpack 'x4N', $p } || return };
    my $far = $s->{far}{ $s->{far_of}{$pdr} } or return;
    return if !$far->{peer} || !(($far->{action} // 0) & 2);
    return push @{ $u->{to_gnb} }, { at => now, peer => $far->{peer}, packet => substr $p, 8 } if $far->{to} != 3;
    g_pdu($u, $far->{peer}, substr $p, 8) unless $u->{loses};
}
sub rules { # the state of a session after a request's IEs
    my ($s, $ie) = @_;
    for my $q (map { ies($_) } @{ $ie->{7} || [] }, @{ $ie->{14} || [] }) {
        my $to = $s->{qer}{ unpack 'N', $q->{109}[0] } //= {};
        $to->{gate} = unpack 'C', $q->{25}[0] if $q->{25};
        for (['mbr', 26], ['gbr', 27]) {
            my ($rate, $type) = @$_;
            $to->{$rate} = join '/', map { hex(unpack 'H*', $_) / 1000 } unpack 'a5a5', $q->{$type}[0] if $q->{$type};
        }
    }
    for my $f (map { ies($_) } @{ $ie->{3} || [] }, @{ $ie->{10} || [] }) {
        my $to = $s->{far}{ unpack 'N', $f->{108}[0] } //= {};
        $to->{action} = unpack 'C', $f->{44}[0] if $f->{44};
        for (map { ies($_) } @{ $f->{4} || [] }, @{ $f->{11} || [] }) {
            $to->{to} = unpack 'C', $_->{42}[0] if $_->{42};
            $to->{peer} = join ':', unpack('x2N', $_->{84}[0]), inet_ntoa(substr $_->{84}[0], 6, 4) if $_->{84} && length $_->{84}[0] >= 10;
        }
    }
    for my $p (map { ies($_) } @{ $ie->{1} || [] }) {
        my $pdi = ies($p->{2}[0]);
        if (my $ue = $pdi->{93} && $pdi->{93}[0]) {
            my $v4 = ord($ue) & 2;
            $s->{ue} = inet_ntoa(substr $ue, 1, 4) if $v4;
            $s->{prefix} = unpack 'H16', substr $ue, $v4 ? 5 : 1 if ord($ue) & 1;
        }
        $s->{routes}{ unpack 'n', $p->{56}[0] } = [@{ $pdi->{153} || [] }, @{ $pdi->{155} || [] }];
        $s->{far_of}{ unpack 'n', $p->{56}[0] } = unpack 'N', $p->{108}[0] if $p->{108};
        $s->{f_teid}{ unpack 'n', $p->{56}[0] } = unpack 'H*', $pdi->{21}[0] if $pdi->{21};
        $s->{pdr}{ unpack 'n', $p->{56}[0] } = $p->{109} ? [map { unpack 'N', $_ } @{ $p->{109} }] : [];
    }
    delete $s->{pdr}{ unpack 'n', ies($_)->{56}[0] } for @{ $ie->{15} || [] };
}
sub on_pfcp {
    my ($u) = @_;
    my $from = recv $u->{socket}, my $p, 65535, 0;
    return unless defined $from && length $p >= 8;
    my ($flags, $type) = unpack 'CC', $p;
    my $at = $flags & 1 ? 12 : 4;
    my $seid = $flags & 1 ? unpack 'x4Q>', $p : 0;
    my $seq = unpack("x${at}N", $p) >> 8;
    my $ie = ies(substr $p, $at + 4);
    $u->{smf} = $from;
    if ($type == 57) { $u->{reported} = unpack 'C', $ie->{19}[0]; return }
    return if $u->{deaf} || $u->{drop}{$type};
    # A request sent again gets the answer of before.
    if (my $before = $u->{answered}{$p}) {
        $u->{socket}->send($before, 0, $from) unless $u->{mute}{$type};
        return;
    }
    push @{ $u->{log} }, { at => now, type => $type, seid => $seid, ie => $ie } unless $type == 1;
    my ($cause, $to, $body) = (1, undef, '');
    my $node = ie(60, "\0", $u->{node});
    my $s = $u->{session}{$seid};
    if ($type == 1) { $body = ie(96, $u->{started}) }
    elsif ($type == 5) {
        # Sessions of before are kept if the SMF asks for that (Session Retention Information).
        $u->{session} = {} unless $ie->{183};
        $body = $node . ie(19, "\1") . ie(96, $u->{started}) . ie(43, $u->{features} // "\x10\0\0\0\0\0") . ($ie->{183} ? ie(184, "\1") : '')
            . ($u->{frames} ? ie(360, "\3") : '');
        $u->{associated} = 1;
    }
    elsif (!$u->{associated}) { ($to, $body) = ($type >= 50 ? 0 : undef, ie(19, "\x48")) }
    elsif ($type == 9) { $u->{session} = {}; $body = $node . ie(19, "\1") }
    elsif ($type == 50 && $u->{refuse_new}) {
        ($to, $body) = (unpack('xQ>', $ie->{57}[0]), $node . ie(19, pack 'C', $u->{refuse_new}));
    }
    elsif ($type == 50 && $u->{has_route} && grep { ies(ies($_)->{2}[0])->{153} } @{ $ie->{1} || [] }) {
        ($to, $body) = (unpack('xQ>', $ie->{57}[0]), $node . ie(19, pack 'C', 73) . ie(40, pack 'n', 153));
    }
    elsif ($type == 50) {
        my $up = ++$next_seid;
        $to = unpack 'xQ>', $ie->{57}[0];
        # One that has the CP F-SEID of another replaces it, as in upfd.
        delete $u->{session}{ $u->{by_cp}{$to} } if $u->{by_cp}{$to};
        $u->{by_cp}{$to} = $up;
        $u->{session}{$up} = $s = { cp => $to, up => $up };
        rules($s, $ie);
        syswrite $u->{notes}, "$up $to " . ($s->{ue} // 'none') . "\n" if $u->{notes};
        $body = $node . ie(19, "\1") . ie(57, pack('CQ>', 2, $up), $u->{node}) . created($u, $ie, $s);
    }
    elsif ($type == 52 || $type == 54) {
        ($to, $cause) = $s ? ($s->{cp}, 1) : (0, 65);
        $cause = $u->{refuse} if $s && $u->{refuse};
        if ($cause == 1 && $type == 52) { rules($s, $ie) }
        elsif ($cause == 1) { delete $u->{session}{$seid} }
        $body = ie(19, pack 'C', $cause) . ($cause == 1 ? created($u, $ie, $s) . ($type == 54 ? $u->{last_usage} // '' : '')
            . ($ie->{77} ? $u->{queried} // '' : '') : '');
    }
    else { return }
    my $answer = $u->{answered}{$p} = pfcp($type + 1, $to, $seq, $body);
    $u->{socket}->send($answer, 0, $from) unless $u->{mute}{$type};
}
sub created { # a Created PDR for each F-TEID the SMF asks for, the same for one CHOOSE ID
    my ($u, $ie, $s) = @_;
    my ($out, %chosen) = '';
    for my $p (map { ies($_) } @{ $ie->{1} || [] }) {
        my $fteid = ies($p->{2}[0])->{21} or next;
        my ($flags, $teid) = unpack 'CN', $fteid->[0];
        next unless $flags & 4 || !$teid; # with CH there is no TEID
        my $new = $flags & 8 ? $chosen{ substr $fteid->[0], 1, 1 } //= ++$next_teid : ++$next_teid;
        $out .= ie(8, ie(56, $p->{56}[0]), ie(21, pack('CN', 1, $new), $u->{n3} // $u->{node}));
        $u->{in}{$new} = [$s, unpack 'n', $p->{56}[0]];
    }
    return $out;
}
sub restart_upf { my ($u) = @_; @$u{qw(session by_cp answered associated started)} = ({}, {}, {}, 0, pack 'N', now + 2208988800) }
# The UPF outlives this process: its sessions are noted in the file PATH, and those noted there before
# are its sessions again.
sub keep_upf { my ($u, $path) = @_;
    if (open my $f, '<', $path) {
        while (<$f>) {
            my ($up, $cp, $ue) = split;
            $u->{session}{$up} = { cp => $cp, up => $up, ue => $ue };
            $u->{by_cp}{$cp} = $up;
            $next_seid = $up if $up > $next_seid;
        }
    }
    open $u->{notes}, '>>', $path or stop("$path: $!");
}
sub got { my ($u, $type, $since) = @_; return grep { $_->{type} == $type && $_->{at} >= ($since // 0) } @{ $upf{$u}{log} } }
sub downlink_data { # the UPF has a packet for a UE without a tunnel
    my ($u, $s) = @_;
    $u->{socket}->send(pfcp(56, $s->{cp}, $next_seq++, ie(39, "\1") . ie(83, ie(56, pack 'n', 2))), 0, $u->{smf});
}

# --- the loop -------------------------------------------------------------------------------------
sub run { # SECS UNTIL: wait SECS, or until UNTIL is true
    my ($secs, $until) = @_;
    my $end = now + $secs;
    while (1) {
        return 1 if $until && $until->();
        my $left = $end - now;
        return 0 if $left <= 0;
        my $bits = '';
        vec($bits, $_, 1) = 1 for keys %listener, keys %connection, keys %upf_of, keys %n3_of;
        next unless select($bits, undef, undef, $left < 0.1 ? $left : 0.1) > 0;
        for my $fd (keys %upf_of) { on_pfcp($upf_of{$fd}) if vec $bits, $fd, 1 }
        for my $fd (keys %n3_of) { on_n3($n3_of{$fd}) if vec $bits, $fd, 1 }
        for my $fd (keys %connection) { on_tcp($connection{$fd}) if $connection{$fd} && vec $bits, $fd, 1 }
        for my $fd (keys %listener) {
            next unless vec $bits, $fd, 1;
            my $s = $listener{$fd}{socket}->accept or next;
            ++$listener{$fd}{connections};
            $connection{ fileno $s } = { socket => $s, in => '', role => $listener{$fd} };
        }
    }
}

# --- the SMF --------------------------------------------------------------------------------------
my %env;
sub start { # YAML under `smf:`, ENVIRONMENT, more arguments in $env{ARGS}
    my ($yaml, %more) = @_;
    mkdir $arg{dir};
    %env = (
        NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
        SMF_PFCP_ADDR => '127.0.0.1', SMF_PFCP_PORT => $arg{pfcp}, SMF_METRICS_PORT => $METRICS, NEXTGCORE_METRICS_BIND => '127.0.0.1',
        UPF_PFCP_ADDR => "127.0.0.1:$upf{psa}{port}", PCF_URI => at('pcf'), ARGS => [], %more);
    delete @env{ grep { !defined $env{$_} } keys %env };
    open my $f, '>', "$arg{dir}/smf.yaml" or stop("$arg{dir}: $!");
    print $f "smf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: $SBI\n", $yaml // '';
    close $f;
    launch();
}
sub launch {
    stop("an SMF is running on port $SBI") if listening();
    my $since = now;
    $smf = fork // stop("fork: $!");
    if (!$smf) {
        my %e = %env;
        my $more = delete $e{ARGS};
        delete $ENV{$_} for grep { /^(SMF|UPF|UDM|PCF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        @ENV{ keys %e } = values %e;
        open STDOUT, '>>', "$arg{dir}/smf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{smf} } $arg{smf}, '-c', "$arg{dir}/smf.yaml", @$more or POSIX::_exit(127);
    }
    run(30, sub { waitpid($smf, POSIX::WNOHANG()) == 0 or stop('the SMF ended'); got('psa', 5, $since) && listening() })
        || stop('the SMF did not start');
    run(1);
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }
sub kill_smf { kill KILL => $smf; waitpid $smf, 0; $smf = undef }

# --- the UEs, their AMF and their gNB --------------------------------------------------------------
my ($MODIFY, $STATUS, $RELEASE) = map { my $end = $_; sub { "/nsmf-pdusession/v1/sm-contexts/$_[0]/$end" } } qw(modify status release);
sub imsi { return sprintf 'imsi-00101%010d', $_[0] }
sub n1 { my ($psi, $pti, $type, @more) = @_; return pack 'C*', 0x2E, $psi, $pti, $type, @more }
# 5GSM messages (TS 24.501 table 9.7.2), and the causes that come right behind the type.
my %NAS = (0xC1 => 'EST-REQUEST', 0xC2 => 'EST-ACCEPT', 0xC3 => 'EST-REJECT', 0xC9 => 'MOD-REQUEST', 0xCA => 'MOD-REJECT',
    0xCB => 'MOD-COMMAND', 0xD1 => 'REL-REQUEST', 0xD2 => 'REL-REJECT', 0xD3 => 'REL-COMMAND', 0xD6 => 'STATUS');
sub nas { # what a 5GSM message is: MOD-COMMAND, or EST-REJECT-27
    my ($m) = @_;
    return 'none' unless defined $m && length $m >= 4;
    my ($type, $cause) = unpack 'x3CC', $m;
    my $name = $NAS{$type} // sprintf '%02X', $type;
    return $name =~ /REJECT|STATUS|REL-COMMAND/ ? "$name-$cause" : $name;
}
my $cookie = 0;
sub create { # UE PSI KEY=>VALUE..., -> the call
    my ($ue, $psi, %more) = @_;
    my $plmn = { mcc => \'"001"', mnc => \'"01"' };
    my $n1 = delete $more{n1} // n1($psi, 1, 0xC1, 0xFF, 0xFF, 0x91);
    my $amf = delete $more{amf} // 'amf';
    return call('POST', '/nsmf-pdusession/v1/sm-contexts', {
        supi => imsi($ue), pduSessionId => $psi, dnn => 'internet', sNssai => { sst => 1 }, requestType => 'INITIAL_REQUEST',
        servingNfId => '6b1d7e3c-0000-4000-8000-000000002666', anType => '3GPP_ACCESS', ratType => 'NR',
        guami => { plmnId => $plmn, amfId => \'"010041"' }, servingNetwork => $plmn,
        smContextStatusUri => at($amf) . "/namf-callback/v1/status/$ue-$psi-" . ++$cookie, n1SmMsg => { contentId => 'n1SmMsg' },
        n2SmInfoType => 'PDU_RES_SETUP_REQ', %more,
    }, n1SmMsg => $n1);
}
sub outcome { my ($call) = @_; return "$call->{status}/" . nas($call->{part}{n1SmMsg}) }
sub reference { my ($call) = @_; return ($call->{headers}{location} // '') =~ m{([^/]+)$} ? $1 : undef }
sub update { my ($r, $body, %part) = @_;
    $body->{$_} = { contentId => $_ } for keys %part;
    return call('POST', $MODIFY->($r), $body, %part);
}
sub ue_sends { my ($r, @n1) = @_; return answer(update($r, {}, n1SmMsg => n1(@n1))) }
sub ran_sends { my ($r, $kind, $transfer) = @_; return answer(update($r, { n2SmInfoType => $kind }, n2SmInfo => $transfer)) }
# A PDU Session Resource Setup Response Transfer: the gNB takes QFI 1 on this TEID.
sub setup_response { return pack 'H*', sprintf '0003e07f000001%08x0001', $_[0] }
sub session { # a session with its user plane, which must work
    my ($ue, $psi, %more) = @_;
    my $made = answer(create($ue, $psi, %more));
    stop("no session for UE $ue: " . outcome($made)) unless $made->{status} eq '201';
    my $s = { ue => $ue, psi => $psi, dnn => $more{dnn} // 'internet', ref => reference($made), made => $made };
    my $up = ran_sends($s->{ref}, 'PDU_RES_SETUP_RSP', setup_response(0x20000 + $ue));
    stop("no user plane for UE $ue: $up->{status}") unless $up->{status} =~ /^2/;
    ($s->{n4}) = sort { $b->{up} <=> $a->{up} } values %{ $upf{psa}{session} };
    return $s;
}
sub to_ue { my ($ue, $since) = @_; return seen('amf', qr{/\Q@{[imsi($ue)]}\E/n1-n2-messages$}, $since) }
sub n1_of { my ($r) = @_; return (grep { defined && length >= 4 && ord == 0x2E } values %{ $r->{part} })[0] }

my ($pcf_decision, $policies) = ({}, 0);
sub decision { my ($up, $down) = @_;
    return { sessRules => { s1 => { sessRuleId => 's1', authSessAmbr => { uplink => "$up Mbps", downlink => "$down Mbps" },
        authDefQos => { '5qi' => 9, arp => { priorityLevel => 8, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } } } };
}
my @for_ue; # what the PCF answers to the next requests of a UE for QoS
my %policy; # the notification URI for each UE and PDU session
sub pcf {
    my ($r) = @_;
    if ($r->{path} =~ m{/sm-policies$}) {
        my $id = ++$policies;
        $policy{"$r->{json}{supi} $r->{json}{pduSessionId}"} = { id => $id, uri => $r->{json}{notificationUri} };
        return [201, $pcf_decision, 'location', at('pcf') . "/npcf-smpolicycontrol/v1/sm-policies/$id"];
    }
    return shift @for_ue if @for_ue && $r->{json}{ueInitResReq};
    return $r->{path} =~ m{/delete$} ? [204] : [200, {}];
}
sub policy_of { my ($s) = @_; return $policy{ imsi($s->{ue}) . " $s->{psi}" } }
sub pcf_notifies { my ($s, $op, $body) = @_; return ask('POST', policy_of($s)->{uri} . "/$op", $body) }
sub pcf_decides { my ($s, $decision) = @_;
    return pcf_notifies($s, 'update', { resourceUri => 'http://pcf/sm-policies/' . policy_of($s)->{id}, smPolicyDecision => $decision });
}

upf('psa', '127.0.0.1', $arg{upf} || ($case =~ /^state-volume/ ? 8806 : 0));
my %idle; # the UEs without a connection: what may be skipped is not sent to them
role(amf => sub { my ($r) = @_;
    return [204] unless $r->{path} =~ m{/imsi-0*(\d+)/n1-n2-messages$};
    my $skip = $r->{json}{skipInd} && grep { imsi($_) =~ /$1$/ } keys %idle;
    return [200, { cause => $skip ? 'N1_MSG_NOT_TRANSFERRED' : 'N1_N2_TRANSFER_INITIATED' }];
});
role(pcf => \&pcf);
$pcf_decision = decision(50, 100);

# --- the cases --------------------------------------------------------------------------------------
my $N4_GAUGES = sub { join '/', map { metric($_) } qw(smf_n4_deletions_unconfirmed smf_n4_establishments_unanswered smf_ipv4_pool_held_addresses) };
sub there { my ($s) = @_; return ask('POST', "/nsmf-pdusession/v1/sm-contexts/$s->{ref}/retrieve", {})->{status} }
# The same for an SMF that is started again. Before #3261 Retrieve did not find its sessions.
sub lives { my ($s) = @_; return answer(update($s->{ref}, { upCnxState => 'DEACTIVATED' }))->{status} }
sub at_upf { my ($name) = @_; return scalar keys %{ $upf{ $name // 'psa' }{session} } }
sub release { my ($s) = @_; return ask('POST', $RELEASE->($s->{ref}), { cause => 'REL_DUE_TO_UE' }) }

# The UPF hears nothing while a UE leaves, and later goes on with its sessions.
sub case_upf_away {
    start();
    my ($stays, $leaves) = (session(1, 5), session(2, 5));
    $upf{psa}{deaf} = 1;
    my $r = release($leaves);
    run(30, sub { $N4_GAUGES->() eq '1/0/1' });
    show(release => $r->{status}, gauges => $N4_GAUGES->());
    $upf{psa}{deaf} = 0;
    run(60, sub { $N4_GAUGES->() eq '0/0/0' });
    my $next = session(3, 5);
    show(gauges => $N4_GAUGES->(), deleted => ($upf{psa}{session}{ $leaves->{n4}{up} } ? 'no' : 'yes'), other => there($stays));
}

# A UPF that sets a session up and whose answer is lost. Then it is heard again, or the SMF is
# killed first, or the UPF is the one that starts again.
sub case_silent_upf {
    start('', ARGS => ['--state-file', $arg{state}]);
    my $stays = session(1, 5);
    for my $then (qw(heard smf-killed upf-restarted)) {
        $upf{psa}{mute}{50} = 1;
        my $made = answer(create(2, 5), 60);
        my ($gauges, $held) = ($N4_GAUGES->(), at_upf());
        kill_smf() if $then eq 'smf-killed';
        restart_upf($upf{psa}) if $then eq 'upf-restarted';
        $upf{psa}{mute} = {};
        launch() if $then eq 'smf-killed';
        run(60, sub { at_upf() == ($then eq 'upf-restarted' ? 0 : 1) && $N4_GAUGES->() eq '0/0/0' });
        show(then => $then, create => outcome($made), gauges => $gauges, held => $held, after => $N4_GAUGES->(),
            upf => at_upf(), other => lives($stays));
        my $again = answer(create(2, 5));
        show(again => outcome($again));
        release({ ref => reference($again) });
    }
}

sub case_stray_complete {
    start();
    my $s = session(1, 5);
    my $r = ue_sends($s->{ref}, 5, 77, 0xD4);
    show(answer => $r->{status}, n1 => nas($r->{part}{n1SmMsg}), session => there($s), upf => at_upf());
}

sub case_pcf_ends {
    start();
    my ($connected, $idle) = (session(1, 5), session(2, 5));
    answer(update($idle->{ref}, { upCnxState => 'DEACTIVATED' }));
    $idle{2} = 1;
    for ([connected => $connected], [idle => $idle]) {
        my ($name, $s) = @$_;
        my $since = now;
        my $r = pcf_notifies($s, 'terminate', { resourceUri => 'http://pcf/x', cause => 'UNSPECIFIED' });
        run(3);
        my ($m) = to_ue($s->{ue}, $since);
        if ($m && $name eq 'connected') {
            ran_sends($s->{ref}, 'PDU_RES_REL_RSP', "\0");
            ue_sends($s->{ref}, 5, 0, 0xD4);
            run(2);
        }
        show(ue => $name, terminate => $r->{status}, after => sprintf('%.1f', $r->{done} - $r->{at}), n1 => nas($m && n1_of($m)),
            n2 => ($m && grep { /n2/i } keys %{ $m->{part} }) ? 'yes' : 'no', session => there($s), upf => at_upf(),
            told => join(',', map { $_->{json}{statusInfo}{resourceStatus} } seen('amf', qr{/status/$s->{ue}-}, $since)));
    }
}

sub case_second_create {
    role(amf2 => $role{amf}{answer});
    start();
    my $old = session(1, 5);
    my $since = now;
    my $new = session(1, 5, amf => 'amf2');
    run(2);
    show(first => there($old), second => there($new), upf => at_upf(),
        old_amf => join(',', map { $_->{json}{statusInfo}{resourceStatus} } seen('amf', qr{/status/}, $since)),
        new_amf => scalar(seen('amf2', qr{/status/}, $since)), pcf => scalar(seen('pcf', qr{/delete$}, $since)));
    # The PCF does not answer the older one; an emergency session does not wait for it.
    my $hold = 1;
    my @held;
    role(pcf => sub { if ($hold && $_[0]{path} =~ /sm-policies$/) { push @held, $_[0]; return } pcf(@_) });
    my $older = create(2, 6, requestType => 'INITIAL_EMERGENCY_REQUEST', dnn => 'sos');
    run(1);
    $hold = 0;
    my $emergency = answer(create(2, 6, requestType => 'INITIAL_EMERGENCY_REQUEST', dnn => 'sos'), 20);
    respond($_->{c}, $_->{stream}, @{ pcf($_) }) for @held;
    answer($older);
    run(2);
    show(emergency => outcome($emergency), after => sprintf('%.1f', $emergency->{done} - $emergency->{at}), older => outcome($older), upf => at_upf());
}

sub case_no_supi {
    role(udm => sub { return [500] });
    start('', with_udm());
    my $pei = 'imeisv-3540910000027300';
    my @emergency = (requestType => 'INITIAL_EMERGENCY_REQUEST', dnn => 'sos', pei => $pei);
    my $asked = sub { my ($p) = @_; # what the PCF was told of the UE
        my ($r) = (seen('pcf', qr{/sm-policies$}))[-1];
        return join '/', map { $r->{json}{$_} // 'none' } qw(invalidSupi pei);
    };
    my $made = answer(create(1, 5, @emergency, supi => undef));
    show(emergency => outcome($made), pcf => $asked->(), upf => at_upf());
    # The next one of the same UE takes its place, and the gNB is reached by the PEI.
    my $next = answer(create(1, 6, @emergency, unauthenticatedSupi => \'true'));
    run(2);
    show(claimed_supi => outcome($next), upf => at_upf(), to_the_pei => scalar(seen('amf', qr{/ue-contexts/$pei/n1-n2-messages$})),
        to_the_supi => scalar(to_ue(1)), udm => scalar(seen('udm', qr{/})));
    show(normal => outcome(answer(create(1, 7, supi => undef, pei => $pei))),
        no_pei => outcome(answer(create(1, 7, requestType => 'INITIAL_EMERGENCY_REQUEST', dnn => 'sos', supi => undef))), upf => at_upf());
}

sub subscribe { my ($name, $body, $role) = @_;
    return ask('POST', '/nsmf-event-exposure/v1/subscriptions', { notifId => $name, notifUri => at($role // 'consumer') . "/$name",
        eventSubs => [{ event => 'PDU_SES_EST' }, { event => 'PDU_SES_REL' }], %$body });
}
sub heard { my ($name, $what, $since) = @_;
    return join ',', map { my $n = $_; map { $what->($_) } @{ $n->{json}{eventNotifs} } } seen('consumer', qr{^/$name$}, $since);
}
my $true = \'true';

sub case_event_targets {
    role(consumer => sub { [204] });
    start();
    my %slice = (sst => 1, sd => '0000a1');
    my %target = (all => { anyUeInd => $true }, gpsi => { gpsi => 'msisdn-27182' }, dnn => { anyUeInd => $true, dnn => 'ims' },
        slice => { anyUeInd => $true, snssai => \%slice });
    show(map { $_ => subscribe($_, $target{$_})->{status} } sort keys %target);
    show(none => subscribe('none', {})->{status}, group => subscribe('group', { groupId => '0a0b0c0d-001-01-01' })->{status});
    my @s = (session(1, 5), session(1, 6, dnn => 'ims', sNssai => \%slice), session(2, 7, sNssai => \%slice, gpsi => 'msisdn-27182'));
    release($_) for @s;
    run(3);
    show(map { $_ => heard($_, sub { substr($_[0]{event}, 8) . "-$_[0]{pduSeId}" }) } sort keys %target);
    show(gpsi => heard('gpsi', sub { $_[0]{gpsi} // 'none' }), supi => (grep { defined $_->{supi} } map { @{ $_->{json}{eventNotifs} } } seen('consumer', qr{^/gpsi$})) ? 'yes' : 'no');
}

sub case_events {
    role(consumer => sub { [204] });
    role(silent => sub { undef });
    start();
    my $took = sub { my $s = answer(create(@_)); return sprintf '%.1f', $s->{done} - $s->{at} };
    my $before = $took->(1, 5);
    subscribe("silent$_", { anyUeInd => $true }, 'silent') for 1 .. 3;
    subscribe('all', { anyUeInd => $true });
    my $since = now;
    my $with = $took->(2, 5);
    my $s = session(3, 5);
    release($s);
    run(3);
    show(create => $before, create_with_silent_consumer => $with, heard => heard('all', sub { substr($_[0]{event}, 8) . "-$_[0]{supi}" =~ s/imsi-0010*1?0*//r }, $since));
    my $once = subscribe('once', { anyUeInd => $true, notifMethod => 'ONE_TIME' });
    my $first = subscribe('now', { anyUeInd => $true, ImmeRep => $true });
    my $expires = POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(now + 5));
    my $short = subscribe('short', { anyUeInd => $true, expiry => $expires });
    run(1);
    my $at_once = heard('now', sub { $_[0]{event} . "-$_[0]{pduSeId}" });
    $at_once = join ',', map { $_->{event} } @{ $first->{json}{eventNotifs} } if $at_once eq '' && ref $first->{json}{eventNotifs};
    session(4, 5);
    session(5, 5);
    run(6);
    my $n = () = heard('short', sub { $_[0]{event} }) =~ /PDU/g;
    session(6, 5);
    run(2);
    my $m = () = heard('short', sub { $_[0]{event} }) =~ /PDU/g;
    show(once => scalar(seen('consumer', qr{^/once$})), once_after => ask('GET', $once->{headers}{location})->{status}, at_once => $at_once,
        before_expiry => $n, after_expiry => $m - $n, short_after => ask('GET', $short->{headers}{location})->{status});
}

sub udm { # %$sm: the subscribed DNNs of slice 1; undef is no answer
    my ($sm, $more) = @_;
    return sub {
        my ($r) = @_;
        return $r->{method} eq 'DELETE' ? [204] : [201, {}, 'location', at('udm') . "$r->{path}/1"] unless $r->{path} =~ /sm-data/ && $r->{method} eq 'GET';
        return $$sm unless ref $$sm eq 'HASH';
        return [200, [{ singleNssai => { sst => 1 }, %{ $more // {} }, dnnConfigurations => $$sm }]];
    };
}
sub dnn { my ($type, $up, $down) = @_;
    return { pduSessionTypes => { defaultSessionType => $type }, sscModes => { defaultSscMode => 'SSC_MODE_1' },
        sessionAmbr => { uplink => "$up Mbps", downlink => "$down Mbps" }, '5gQosProfile' => { '5qi' => 9, arp => { priorityLevel => 8, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } };
}
sub with_udm { return (SMF_UDM => 1, UDM_SBI_ADDR => '127.0.0.1', UDM_SBI_PORT => $role{udm}{port}) }
sub sdm_changes { # the UDM tells that the subscription of a UE has changed
    my ($s) = @_;
    my ($r) = grep { $_->{method} eq 'POST' && index($_->{json}{callbackReference}, "/$s->{ref}/") > 0 } seen('udm', qr{/sdm-subscriptions$});
    return ask('POST', $r->{json}{callbackReference}, { notifyItems => [{ resourceId => $r->{json}{monitoredResourceUris}[0],
        changes => [{ op => 'REPLACE', path => '/', newValue => {} }] }] });
}

sub case_subscription {
    my $subscribed = { internet => dnn('IPV4', 30, 60), six => dnn('IPV6', 30, 60) };
    my $sm = $subscribed;
    role(udm => udm(\$sm));
    start('', with_udm());
    my $s = session(1, 5);
    my ($p) = seen('pcf', qr{/sm-policies$});
    show(subscribed => outcome($s->{made}), ambr => join('/', map { $p->{json}{subsSessAmbr}{$_} =~ s/ //r } qw(uplink downlink)));
    show(dnn => outcome(answer(create(2, 5, dnn => 'other'))), type => outcome(answer(create(3, 5, dnn => 'six'))));
    $sm = undef;
    my $silent = answer(create(4, 5));
    $sm = $subscribed;
    my $again = answer(create(4, 5));
    show(silent => outcome($silent), again => outcome($again));
    $sm = [500, { status => 500 }];
    my $told = sdm_changes($s);
    run(3);
    show(notified => $told->{status}, session => there($s), upf => at_upf());
    my ($put, $delete) = map { my $m = $_; scalar grep { $_->{method} eq $m } seen('udm', qr{/smf-registrations/}) } qw(PUT DELETE);
    show(sessions => at_upf(), registrations => $put - $delete);
}

# A subscription with secondaryAuth for two DNNs, and no DN-AAA server for either.
sub case_secondary_auth {
    my $log = "$arg{dir}/smf.log";
    my $from = -s $log // 0;
    my $needs = { %{ dnn('IPV4', 30, 60) }, secondaryAuth => $true };
    my $sm = { internet => $needs, ims => $needs, other => dnn('IPV4', 30, 60) };
    role(udm => udm(\$sm));
    start('', with_udm());
    my $answer = sub { my ($ue, $dnn) = @_; return outcome(answer(create($ue, 5, dnn => $dnn))) };
    show(internet => $answer->(1, 'internet'), again => $answer->(2, 'internet'), ims => $answer->(3, 'ims'), other => $answer->(4, 'other'), upf => at_upf());
    open my $f, '<', $log or stop("no log: $!");
    seek $f, $from, 0;
    show(counted => metric('smf_secondary_authentication_total{result="not_possible"}'), named => join(',', map { /DNN (\S+): the subscription asks for a secondary/ } <$f>));
}

sub case_admission {
    my $free = { map { $_ => dnn('IPV4', 30, 60) } qw(internet ims other) };
    my ($sm, $more) = ($free, {});
    role(udm => sub { udm(\$sm, $more)->(@_) });
    start("  session:\n    - {subnet: 10.45.0.0/16, gateway: 10.45.0.1, dnn: internet}\n    - {subnet: 10.46.0.0/16, gateway: 10.46.0.1, dnn: ims}\n", with_udm());
    my ($a, $b) = (session(1, 5), session(1, 6, dnn => 'ims'));
    show(internet => $a->{n4}{ue}, ims => $b->{n4}{ue}, other => outcome(answer(create(1, 7, dnn => 'other'))));
    $more = { odbPacketServices => 'ALL_PACKET_SERVICES' };
    my $since = now;
    my $told = sdm_changes($a);
    sdm_changes($b);
    run(3);
    my @commands = sort map { nas(n1_of($_)) } to_ue(1, $since);
    show(barred => $told->{status}, commands => join(',', @commands) || 'none', upf => at_upf(), create => outcome(answer(create(1, 8))));
    $more = {};
    show(unbarred => outcome(answer(create(1, 8))));
}

# The Security Indication (IE 138) of a PDU Session Resource Setup Request Transfer.
sub indication { my ($transfer) = @_;
    return 'none' unless defined $transfer;
    return $transfer =~ /\0\x8A\0(.)/s ? unpack 'H*', substr $transfer, $+[0], ord $1 : 'absent';
}
sub case_up_security {
    start("  up_security:\n    - {dnn: ims, integrity: required, confidentiality: required}\n");
    my $s = session(1, 5, dnn => 'ims');
    show(create => indication($s->{made}{part}{n2SmInfo}), other_dnn => indication(session(2, 5)->{made}{part}{n2SmInfo}),
        no_integrity => outcome(answer(create(3, 5, dnn => 'ims', n1 => n1(5, 1, 0xC1, 1, 1, 0x91)))));
    answer(update($s->{ref}, { upCnxState => 'DEACTIVATED' }));
    my $r = answer(update($s->{ref}, { upCnxState => 'ACTIVATING' }));
    show(service_request => indication($r->{part}{n2SmInfo}));
    # The gNB: "UP integrity protection not possible" (radioNetwork 37).
    my $since = now;
    $r = ran_sends($s->{ref}, 'PDU_RES_SETUP_FAIL', "\x01\x28");
    run(3);
    show(refused => $r->{status}, n1 => join(',', nas($r->{part}{n1SmMsg}), map { nas(n1_of($_)) } to_ue(1, $since)));
}

sub case_modification {
    start();
    # The AMF names the N2 information it expects for the one, and not for the other.
    my %asked = (named => { n2SmInfoType => 'PDU_RES_MOD_REQ' }, unnamed => {});
    my %s = (named => session(1, 5), unnamed => session(2, 5));
    my ($since, %r) = now;
    $r{$_} = answer(update($s{$_}{ref}, $asked{$_}, n1SmMsg => n1(5, 9, 0xC9))) for sort keys %s;
    run(20, sub { to_ue(1, $since) && to_ue(2, $since) });
    my (%again, %done);
    ($again{$_}) = to_ue($s{$_}{ue}, $since) for keys %s;
    $done{$_} = ue_sends($s{$_}{ref}, 5, 9, 0xCC)->{status} for sort keys %s;
    run(18);
    for (sort keys %s) {
        my $m = $again{$_};
        show(n2_type => $_, command => nas($r{$_}{part}{n1SmMsg}), again_after => $m ? sprintf('%.0f', $m->{at} - $r{$_}{done}) : 'never',
            same => $m && n1_of($m) eq ($r{$_}{part}{n1SmMsg} // '') ? 'yes' : 'no', n2 => $m && keys %{ $m->{part} } == 2 ? 'yes' : 'no',
            complete => $done{$_}, sent => scalar(my @all = to_ue($s{$_}{ue}, $since)));
    }
    my $s = $s{named};
    release($s{unnamed});
    my $command = ue_sends($s->{ref}, 5, 10, 0xD1);
    my $ignored = ue_sends($s->{ref}, 5, 11, 0xC9);
    my $end = ue_sends($s->{ref}, 5, 10, 0xD4);
    ran_sends($s->{ref}, 'PDU_RES_REL_RSP', "\0");
    run(2);
    show(release => nas($command->{part}{n1SmMsg}), modification => $ignored->{status} . '/' . nas($ignored->{part}{n1SmMsg}), complete => $end->{status},
        session => there($s), upf => at_upf());
}

sub case_failed_activation {
    start();
    my $s = session(1, 5);
    answer(update($s->{ref}, { upCnxState => 'DEACTIVATED' }));
    answer(update($s->{ref}, { upCnxState => 'ACTIVATING' }));
    $upf{psa}{drop}{52} = 1;
    my $r = answer(update($s->{ref}, { n2SmInfoType => 'PDU_RES_SETUP_RSP' }, n2SmInfo => setup_response(0x30001)), 60);
    my $since = now;
    $upf{psa}{drop} = {};
    run(60, sub { got('psa', 5, $since) }); # the SMF has given the association up
    run(1);
    show(failed => $r->{status}, state => $r->{json}{upCnxState});
    $since = now;
    downlink_data($upf{psa}, $s->{n4});
    run(5, sub { $upf{psa}{reported} && to_ue(1, $since) });
    show(report => $upf{psa}{reported}, paged => scalar(to_ue(1, $since)));
    answer(update($s->{ref}, { upCnxState => 'ACTIVATING' }));
    $r = ran_sends($s->{ref}, 'PDU_RES_SETUP_RSP', setup_response(0x30002));
    show(next => $r->{status}, state => $r->{json}{upCnxState}, tunnel => $s->{n4}{far}{2}{peer});
}

sub case_ran_refusal {
    start();
    my $s = session(1, 5);
    my $qer = sub { join ',', map { $_->{mbr} } grep { $_->{mbr} } map { $s->{n4}{qer}{$_} } sort keys %{ $s->{n4}{qer} } };
    my ($before, $since) = ($qer->(), now);
    pcf_decides($s, decision(10, 20));
    run(3, sub { to_ue(1, $since) });
    my $during = $qer->();
    my $r = ran_sends($s->{ref}, 'PDU_RES_MOD_FAIL', "\0\0");
    run(20);
    show(before => $before, during => $during, refused => $r->{status}, after => $qer->(), commands => scalar(to_ue(1, $since)));
}

# A rule on the default flow for what comes from one address, with its gate closed and open.
sub case_pcc_gate {
    start();
    my $s = session(1, 5);
    my $gates = sub { my ($n4) = $s->{n4}; join ',', map { my $p = $_; map { "$p-" . ($n4->{qer}{$_}{gate} // 'none') } @{ $n4->{pdr}{$p} } } grep { $_ > 2 } sort { $a <=> $b } keys %{ $n4->{pdr} } };
    my $decide = sub { my ($status, $direction, $since) = (@_, now);
        my $r = pcf_decides($s, { pccRules => { p1 => { pccRuleId => 'p1', precedence => 20, refTcData => ['t1'], refQosData => ['q1'],
                flowInfos => [{ flowDescription => 'permit out ip from 192.0.2.1 to assigned', flowDirection => $direction }] } },
            traffContDecs => { t1 => { tcId => 't1', flowStatus => $status } },
            qosDecs => { q1 => { qosId => 'q1', '5qi' => 9, maxbrDl => '5 Mbps', maxbrUl => '5 Mbps', arp => { priorityLevel => 8, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } },
            policyCtrlReqTriggers => ['SUCC_RES_ALLO'], lastReqRuleData => [{ refPccRuleIds => ['p1'], reqData => ['SUCC_RES_ALLO'] }] });
        run(3);
        my @told = map { my $j = $_->{json}; join '+', @{ $j->{repPolicyCtrlReqTriggers} || [] }, map { "$_->{ruleStatus}:" . ($_->{failureCode} // '') . ':' . join('/', @{ $_->{pccRuleIds} }) } @{ $j->{ruleReports} || [] } } seen('pcf', qr{/update$}, $since);
        my @answered = ref $r->{json} eq 'ARRAY' ? map { map { "$_->{ruleStatus}:" . ($_->{failureCode} // '') } @{ $_->{ruleReports} || [] } } @{ $r->{json} } : ();
        show(status => $status, direction => $direction, notify => $r->{status}, answer => join(',', @answered) || 'none', gates => $gates->(), pcf => join(',', @told) || 'none');
    };
    $decide->('DISABLED', 'DOWNLINK');
    $decide->('ENABLED', 'DOWNLINK');
    $decide->('DISABLED', 'BIDIRECTIONAL');
}

# Two sessions whose rule the PCF has charged, and the same decision once more.
sub case_not_charged {
    my $log = "$arg{dir}/smf.log";
    my $from = -s $log // 0;
    my %charged = (pccRules => { p1 => { pccRuleId => 'p1', precedence => 20, refQosData => ['q1'], refChgData => ['c1'],
            flowInfos => [{ flowDescription => 'permit out ip from 192.0.2.1 to assigned', flowDirection => 'BIDIRECTIONAL' }] } },
        qosDecs => { q1 => { qosId => 'q1', defQosFlowIndication => \'true' } }, chgDecs => { c1 => { chgId => 'c1', offline => \'true' } });
    $pcf_decision = { %$pcf_decision, %charged };
    start();
    my ($s, $other) = (session(1, 5), session(2, 5));
    my $r = pcf_decides($s, \%charged);
    run(1);
    open my $f, '<', $log or stop("no log: $!");
    seek $f, $from, 0;
    show(creates => join(',', map { outcome($_->{made}) } $s, $other), notify => $r->{status},
        rules => metric('smf_pcc_rules_not_charged_total'), named => scalar(grep { /charged, and there is no CHF for the session/ } <$f>));
}

# Rules for what a UE sends to one address: one from the start, one later.
sub case_uplink_rule {
    my $rule = sub { my ($id, $precedence, $address, $direction) = @_;
        return pccRules => { $id => { pccRuleId => $id, precedence => $precedence, refQosData => ["q$id"],
                flowInfos => [{ flowDescription => "permit out ip from $address to assigned", flowDirection => $direction }] } },
            qosDecs => { "q$id" => { qosId => "q$id", '5qi' => 9, maxbrUl => '2 Mbps', arp => { priorityLevel => 8, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } };
    };
    $pcf_decision = { %$pcf_decision, $rule->('p1', 20, '192.0.2.1', 'BIDIRECTIONAL') };
    start();
    my $s = session(1, 5);
    my $n4 = $s->{n4};
    my $at = sub { my ($p) = @_; return !$n4->{pdr}{$p} ? 'none' : join '-', ($n4->{f_teid}{$p} // 'none'), map { "$_:$n4->{qer}{$_}{mbr}" } @{ $n4->{pdr}{$p} } };
    show(create => outcome($s->{made}), session => $n4->{f_teid}{1}, uplink => $at->(1024));
    # The UPF gave the session one F-TEID, which the gNB has.
    my $n3 = unpack 'H*', pack('CN', 1, $next_teid) . inet_aton('127.0.0.1');
    my $r = pcf_decides($s, { $rule->('p2', 30, '192.0.2.2', 'UPLINK') });
    run(1);
    show(notify => $r->{status}, uplink => $at->(1025) =~ s/^$n3/n3/r);
    $r = pcf_decides($s, { pccRules => { p1 => undef } });
    run(1);
    show(removed => $r->{status}, uplink => join ',', grep { $_ >= 1024 } sort { $a <=> $b } keys %{ $n4->{pdr} });
}

# A decision with a rule for a TSC flow and the containers for the ports and the bridge, to a UPF with
# the TSCU feature and to one without. Then the rule goes, and the PCF says nothing of the containers.
sub case_tsc {
    my $log = "$arg{dir}/smf.log";
    for my $tscu (1, 0) {
        my $from = -s $log // 0;
        $upf{psa}{features} = $tscu ? "\x10\0\0\x40\0\0\0" : "\x10\0\0\0\0\0\0";
        start();
        my ($s, $since) = (session(1, 5), now);
        my $n4 = $s->{n4};
        my $at = sub { my ($p) = @_; return !$n4->{pdr}{$p} ? 'none' : join '-', map { "$_:$n4->{qer}{$_}{mbr}" } @{ $n4->{pdr}{$p} } };
        my $tsc = sub { join(',', map { unpack 'H*', $_ } map { @{ $_->{ie}{199} || [] } } got('psa', 52, $since)) || 'none' };
        my $r = pcf_decides($s, { pccRules => { p1 => { pccRuleId => 'p1', precedence => 20, refQosData => ['q1'],
                    tscaiInputDl => { periodicity => 1000, burstArrivalTime => '2026-01-01T00:00:00Z' },
                    flowInfos => [{ flowDescription => 'permit out ip from 192.0.2.1 to assigned', flowDirection => 'BIDIRECTIONAL' }] } },
            qosDecs => { q1 => { qosId => 'q1', '5qi' => 82, gbrUl => '1 Mbps', gbrDl => '2 Mbps', maxbrUl => '3 Mbps', maxbrDl => '4 Mbps',
                    arp => { priorityLevel => 3, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } },
            tsnBridgeManCont => { bridgeManCont => '4eI=' }, tsnPortManContDstt => { portManCont => '0Q==', portNum => 1 },
            tsnPortManContNwtts => [{ portManCont => '8fLz', portNum => 7 }] });
        run(1);
        open my $f, '<', $log or stop("no log: $!");
        seek $f, $from, 0;
        show(tscu => $tscu, notify => $r->{status}, downlink => $at->(512), uplink => $at->(1024), containers => $tsc->(),
            told => scalar(grep { /did not advertise TSCU/ } <$f>));
        $since = now;
        $r = pcf_decides($s, { pccRules => { p1 => undef } });
        run(1);
        show(removed => $r->{status}, downlink => $at->(512), uplink => $at->(1024), containers => $tsc->(), session => there($s));
        kill_smf();
    }
}

# The UE asks for a QoS rule with a guaranteed bit rate, and deletes it. The PCF refuses another
# one, and is not asked for one with an unknown packet filter component.
sub case_ue_qos {
    start();
    my $s = session(1, 5);
    # UDP from 192.0.2.1 port 5004, both directions, precedence 101; 5QI 1, 1 Mbps each way.
    my $rule = pack 'H*', '7a001600001321300e10c0000201ffffffff301150138c6500';
    my $flow = pack 'H*', '790010002043010101020306000103030600' . '01';
    my $asks = sub { my ($pti, $ies) = @_;
        my $from = now;
        my $r = ue_sends($s->{ref}, 5, $pti, 0xC9, unpack 'C*', $ies);
        my ($got) = map { $_->{json}{ueInitResReq} } seen('pcf', qr{/update$}, $from);
        my $asked = $got ? join '+', $got->{ruleOp}, $got->{pccRuleId} // (), (map { tr/ /_/r } map { $_->{packFiltCont} // $_->{packFiltId} } @{ $got->{packFiltInfo} }),
            $got->{reqQos} ? "$got->{reqQos}{'5qi'}:$got->{reqQos}{gbrUl}" =~ tr/ /_/r : () : 'nothing';
        my $n1 = $r->{part}{n1SmMsg} // '';
        show(ue => "$r->{status}/" . nas($n1), pcf => $asked, qos => nas($n1) eq 'MOD-COMMAND' && length $n1 > 12 ? unpack 'H*', substr $n1, 12 : 'none');
    };
    push @for_ue, [200, { pccRules => { ue1 => { pccRuleId => 'ue1', precedence => 101, refQosData => ['q1'],
            flowInfos => [{ flowDescription => 'permit out 17 from 192.0.2.1 5004 to assigned', flowDirection => 'BIDIRECTIONAL', packFiltId => 'f7' }] } },
        qosDecs => { q1 => { qosId => 'q1', '5qi' => 1, gbrUl => '1 Mbps', gbrDl => '1 Mbps', arp => { priorityLevel => 3, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } } }];
    $asks->(7, $rule . $flow);
    my $gnb = ran_sends($s->{ref}, 'PDU_RES_MOD_RSP', "\0")->{status};
    show(gnb => $gnb, complete => ue_sends($s->{ref}, 5, 7, 0xCC)->{status}, qer => $s->{n4}{qer}{769}{mbr});
    push @for_ue, [403, { cause => 'POLICY_CONTEXT_DENIED' }];
    $asks->(8, $rule . $flow);
    $asks->(9, pack 'H*', '7a000a000007212002770165' . '00');
    push @for_ue, [200, { pccRules => { ue1 => \'null' } }];
    $asks->(10, pack 'H*', '7a00040100' . '0140');
}
# The access of the UE in the policy create, its changes, and the revalidation time.
sub case_policy_access {
    start('', ARGS => ['--state-file', $arg{state}]);
    my $network = sub { return { mcc => \'"262"', mnc => \"\"$_[0]\"" } };
    my $at = sub { my $plmn = $network->('01');
        return { nrLocation => { tai => { plmnId => $plmn, tac => \'"0001"' }, ncgi => { plmnId => $plmn, nrCellId => \"\"$_[0]\"" } } };
    };
    my $amf = sub { my ($id, $guami) = @_;
        return (servingNfId => "6b1d7e3c-0000-4000-8000-00000000$id", guami => { plmnId => $network->('01'), amfId => \"\"$guami\"" });
    };
    my $says = sub { my ($j) = @_;
        my ($n, $l, $nf) = @{ $j || {} }{qw(servingNetwork userLocationInfo servNfId)};
        return (network => $n && "$n->{mcc}-$n->{mnc}", cell => $l && $l->{nrLocation}{ncgi}{nrCellId},
            amf => $nf && substr($nf->{servNfInstId}, -4) . "/$nf->{guami}{amfId}");
    };
    my $s = session(1, 5, $amf->('2666', '010041'), servingNetwork => $network->('01'), ueLocation => $at->('000000010'),
        gpsi => 'msisdn-2722', pei => 'imeisv-3540910000027300');
    my ($create) = map { $_->{json} } seen('pcf', qr{/sm-policies$});
    show(create => '201/EST-ACCEPT', access => join('/', map { $_ // 'none' } @$create{qw(accessType ratType)}), $says->($create),
        ue => join '/', map { $_ // 'none' } @$create{qw(gpsi pei)});
    pcf_decides($s, { policyCtrlReqTriggers => [qw(PLMN_CH SCNN_CH SCELL_CH RE_TIMEOUT)] });
    for ([cell => { ueLocation => $at->('000000020') }], [network => { servingNetwork => $network->('02') }],
        [amf => { $amf->('2727', '020041'), smContextStatusUri => at('amf') . '/namf-callback/v1/status/new' }], [unasked => { ratType => 'NR_REDCAP' }]) {
        my ($name, $body) = @$_;
        my $from = now;
        answer(update($s->{ref}, $body));
        run(2, sub { seen('pcf', qr{/update$}, $from) });
        my ($heard) = map { $_->{json} } seen('pcf', qr{/update$}, $from);
        show(change => $name, pcf => $heard && join('+', @{ $heard->{repPolicyCtrlReqTriggers} }), $name eq 'unasked' ? () : $says->($heard));
    }
    my ($from, $time) = (now, int(now) + 16);
    my $r = pcf_decides($s, { revalidationTime => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime $time) });
    run(1);
    kill_smf();
    launch();
    run($time + 3 - now, sub { seen('pcf', qr{/update$}, $from) });
    my ($asked) = seen('pcf', qr{/update$}, $from);
    show(revalidation => $r->{status}, asked => $asked && join('+', @{ $asked->{json}{repPolicyCtrlReqTriggers} }),
        before_the_time => $asked && $asked->{at} < $time ? 'yes' : 'no', smf => 'killed');
}
# A rule with a guaranteed bit rate, on a QoS flow of its own. The gNB and the UE take it, the gNB
# cannot keep the rate for a while, and it has no resources for another one.
sub case_qos_flow {
    start();
    my $s = session(1, 5);
    my ($n4, $since) = ($s->{n4}, 0);
    my $decide = sub { my ($id, $precedence, $five_qi) = @_;
        $since = now;
        return pcf_decides($s, { pccRules => { $id => { pccRuleId => $id, precedence => $precedence, refQosData => ["q$id"],
                flowInfos => [{ flowDescription => "permit out ip from 192.0.2.$precedence to assigned", flowDirection => 'BIDIRECTIONAL' }] } },
            policyCtrlReqTriggers => ['QOS_NOTIF'],
            qosDecs => { "q$id" => { qosId => "q$id", '5qi' => $five_qi, qnc => \'true', gbrUl => '1 Mbps', gbrDl => '2 Mbps', maxbrUl => '3 Mbps', maxbrDl => '4 Mbps',
                arp => { priorityLevel => 3, preemptCap => 'NOT_PREEMPT', preemptVuln => 'PREEMPTABLE' } } } })->{status};
    };
    my $at = sub { my ($p) = @_; return !$n4->{pdr}{$p} ? 'none' : join '-', map { "$_:$n4->{qer}{$_}{mbr}" } @{ $n4->{pdr}{$p} } };
    # The QoS rules and flow descriptions behind the Session-AMBR of the last command.
    my $told = sub { my ($n) = @_;
        run(5, sub { to_ue(1, $since) >= $n });
        my @commands = to_ue(1, $since);
        return @commands < $n ? 'none' : unpack 'H*', substr n1_of($commands[$n - 1]) // '', 12;
    };
    my $r = $decide->('p1', 20, 1);
    show(notify => $r, downlink => $at->(512), uplink => $at->(1024), ue => $told->(1));
    show(gnb => ran_sends($s->{ref}, 'PDU_RES_MOD_RSP', "\0")->{status}, complete => ue_sends($s->{ref}, 5, 0, 0xCC)->{status});
    # The gNB cannot keep the rate, and then it can.
    for my $transfer ('400028', '400020') {
        my $from = now;
        my $answer = ran_sends($s->{ref}, 'PDU_RES_NTY', pack 'H*', $transfer);
        run(5, sub { seen('pcf', qr{/update$}, $from) });
        my @heard = map { my $j = $_->{json}; join '+', @{ $j->{repPolicyCtrlReqTriggers} || [] }, map { "$_->{notifType}:" . join '/', @{ $_->{refPccRuleIds} } } @{ $j->{qncReports} || [] } } seen('pcf', qr{/update$}, $from);
        show(notified => $answer->{status}, pcf => join(',', @heard) || 'none');
    }
    $r = $decide->('p2', 30, 2);
    my $up = $at->(1025);
    $told->(1);
    my $refused = ran_sends($s->{ref}, 'PDU_RES_MOD_RSP', pack 'H*', '04000816');
    my $ue = $told->(2);
    run(5, sub { seen('pcf', qr{/update$}, $since) });
    my @reports = map { map { "$_->{ruleStatus}:$_->{failureCode}:" . join '/', @{ $_->{pccRuleIds} } } @{ $_->{json}{ruleReports} || [] } } seen('pcf', qr{/update$}, $since);
    show(notify => $r, uplink => $up, refused => $refused->{status}, then => $at->(1025), first => $at->(1024), ue => $ue, pcf => join(',', @reports) || 'none');
}

sub case_iupf_unanswered {
    upf('iupf', '127.0.0.2');
    start("  intermediate_upf:\n    pfcp: 127.0.0.1:$upf{iupf}{port}\n");
    run(10, sub { $upf{iupf}{associated} });
    # With a session that stays, the SMF asks the I-UPF to keep its sessions when it is back.
    my $stays = session(9, 5);
    $upf{iupf}{mute}{50} = 1;
    my $s = answer(create(1, 5), 60);
    show(create => outcome($s), after => sprintf('%.0f', $s->{done} - $s->{at}), n3 => gnb_sends_to($s), iupf => at_upf('iupf'), gauges => $N4_GAUGES->());
    $upf{iupf}{mute} = {};
    run(60, sub { at_upf('iupf') == 1 && $N4_GAUGES->() eq '0/0/0' });
    show(iupf => at_upf('iupf'), psa => at_upf(), gauges => $N4_GAUGES->());
    my $next = answer(create(2, 5));
    show(next => outcome($next), n3 => gnb_sends_to($next), iupf => at_upf('iupf'));
}
sub gnb_sends_to { my ($call) = @_; # the UPF that the setup request names
    my $transfer = $call->{part}{n2SmInfo} // '';
    return $transfer =~ /\x7F\0\0([\1\2])/ ? { 1 => 'psa', 2 => 'iupf' }->{ ord $1 } : 'none';
}

sub case_limits {
    start("global:\n  max:\n    ue: 2\n");
    my $refused = sub { metric('smf_limit_refusals_total{limit="ue"}') };
    # More than the 1024 that an SMF took in its life before #3258.
    my %outcome;
    for my $ue (1 .. 1100) {
        my $made = answer(create($ue, 5));
        ++$outcome{ outcome($made) };
        release({ ref => reference($made) }) if $made->{status} eq '201';
    }
    show(one_by_one => join(',', map { "$outcome{$_}x$_" } sort keys %outcome), refused => $refused->(), upf => at_upf());
    my ($first, $second) = (session(1, 5), session(2, 5));
    show(third => outcome(answer(create(3, 5))), refused => $refused->(), upf => at_upf());
    release($first);
    run(5, sub { at_upf() == 1 });
    show(after_release => outcome(answer(create(3, 5))), refused => $refused->(), other => there($second));
}

# A UPF of an earlier release has a shorter UP Function Features IE.
sub case_older_upf {
    $upf{psa}{features} = "\x10\0";
    start();
    my $made = answer(create(1, 5));
    my ($n4) = got('psa', 50);
    my @asked = $n4 ? map { ies(ies($_)->{2}[0])->{21} || () } @{ $n4->{ie}{1} } : ();
    show(associations => scalar(got('psa', 5)), create => outcome($made), f_teid => join(',', map { unpack 'H*', $_->[0] } @asked) || 'none');
}

# The NRF gives the PCFs in another order after the sessions are there, and then the PCF of the
# sessions goes away.
sub case_two_pcfs {
    my %set = (pcf => ['set1.pcfset.5gc.mnc001.mcc001'], pcf2 => [], pcf3 => ['set1.pcfset.5gc.mnc001.mcc001']);
    my @listed = qw(pcf pcf2);
    role($_ => sub { [404, { status => 404 }] }) for qw(pcf2);
    role(pcf3 => sub { [204] });
    role(nrf => sub { my ($r) = @_;
        return [201, $r->{json}] if $r->{method} eq 'PUT';
        return [204] unless $r->{path} =~ m{/nf-instances\?};
        my @pcfs = $r->{path} =~ /target-nf-type=PCF/ ? @listed : ();
        my $place = 0; # the first of the list is the one to take
        return [200, { validityPeriod => 1, nfInstances => [map { {
            nfInstanceId => "27240000-0000-4000-8000-00000000000" . (/(\d)/ ? $1 : 1), nfType => 'PCF', nfStatus => 'REGISTERED', priority => ++$place,
            ipv4Addresses => ['127.0.0.1'], nfSetIdList => $set{$_}, nfServices => [{ serviceInstanceId => 'a',
                serviceName => 'npcf-smpolicycontrol', scheme => 'http', nfServiceStatus => 'REGISTERED',
                versions => [{ apiVersionInUri => 'v1', apiFullVersion => '1.0.0' }],
                ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{$_}{port} }] }] } } @pcfs] }];
    });
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n  nsi_list: ['Slice A, 1', nsi-2]\n  nsac_service_area: north\n", PCF_URI => undef);
    my ($profile) = grep { $_->{method} eq 'PUT' } seen('nrf', qr{/nf-instances/});
    show(nsi_list => join(';', map { tr/ /_/r } @{ $profile->{json}{nsiList} // [] }) || 'none');
    my @s = map { session($_, 5) } 1 .. 20;
    my $connections = $role{pcf}{connections};
    show(sessions => scalar(seen('pcf', qr{/sm-policies$})), connections => $connections <= 4 ? 'kept' : $connections);
    my (%sai, @sai); # the NSAC service areas that the NRF is asked for
    $_->{path} =~ /[?&]nsac-sai=([^&]*)/ && !$sai{$1}++ && push @sai, $1 for seen('nrf', qr{target-nf-type=NSACF});
    show(nsac_sai => join(',', @sai) || 'none');
    @listed = reverse @listed;
    my $ends = sub { my ($op, $since) = @_; # where such a request went
        return join(',', map { my $n = $_; map { $n } seen($n, qr{/$op$}, $since) } qw(pcf pcf2 pcf3)) || 'none';
    };
    my $since = now;
    my $r = ue_sends($s[0]{ref}, 5, 9, 0xC9);
    show(modification => outcome($r), update => $ends->('update', $since));
    release($s[1]);
    run(5, sub { $ends->('delete', $since) ne 'none' });
    show(delete => $ends->('delete', $since));
    # Its PCF is gone, and the other one does not have the association.
    gone('pcf');
    $since = now;
    release($s[2]);
    run(6);
    show(gone => $ends->('delete', $since));
    back('pcf');
    run(150, sub { $ends->('delete', $since) ne 'none' });
    show(back => $ends->('delete', $since));
    # The third PCF is of the same set.
    gone('pcf');
    push @listed, 'pcf3';
    $since = now;
    release($s[3]);
    run(15, sub { $ends->('delete', $since) ne 'none' });
    show(same_set => $ends->('delete', $since));
}

my $ue = 0; # so many sessions, four of each UE
sub many { # N more of them, 20 at a time or all at once -> the times; EACH hears of each answer
    my ($n, $at_once, $each) = @_;
    my (@open, @took);
    my $last = $ue + $n;
    while ($ue < $last || @open) {
        while ($ue < $last && @open < $at_once) { ++$ue; push @open, create(1 + int($ue / 4), 5 + $ue % 4) }
        run(60, sub { grep { $_->{done} } @open });
        for (grep { $_->{done} } @open) {
            stop('a create failed: ' . outcome($_)) unless ($_->{status} // '') eq '201';
            push @took, $_->{done} - $_->{at};
            $each->($_) if $each;
        }
        @open = grep { !$_->{done} } @open;
    }
    return sort { $a <=> $b } @took;
}
my $WRITES = sub { map { metric("smf_state_write_duration_seconds_$_") } qw(sum count) };

sub case_state_file {
    my $limit = "global:\n  max:\n    ue: 4000\n"; # 16,000 sessions
    my @sessions = split /,/, $arg{sessions};
    my $with = sub { # so many sessions, then 100 creates at once -> the times
        my ($sessions) = @_;
        many($sessions - $ue, 20) if $sessions > $ue;
        return many(100, 100);
    };
    # The control: the same without a state file. This process answers for the PCF, the AMF and
    # the UPF and has its part in each time.
    start($limit);
    my %without = map { $_ => ($with->($_))[94] } @sessions;
    kill_smf();
    restart_upf($upf{psa});
    $upf{psa}{log} = [];
    $ue = 0;
    sleep 60 if $sessions[-1] > 5000; # the ports of closed connections are free again
    unlink $arg{state};
    start($limit, ARGS => ['--state-file', $arg{state}]);
    for my $sessions (@sessions) {
        many($sessions - $ue, 20) if $sessions > $ue;
        my ($sum, $count) = $WRITES->();
        my @took = $with->($sessions);
        my ($sum2, $count2) = $WRITES->();
        show(sessions => $sessions, creates => scalar(@took), control => $without{$sessions} < 0.5 ? 'valid' : 'too-slow',
            p95_without => sprintf('%.3f', $without{$sessions}), p95 => sprintf('%.3f', $took[94]), median => sprintf('%.3f', $took[49]),
            write => $count2 ne 'none' && $count2 > $count ? sprintf('%.3f', ($sum2 - $sum) / ($count2 - $count)) : 'none', failures => metric('smf_state_write_failures_total'));
    }
    my $s = session(5001, 5);
    my $made = answer(create(5002, 5));
    kill_smf();
    my $held = at_upf();
    launch();
    my $r = ran_sends(reference($made), 'PDU_RES_SETUP_RSP', setup_response(0x40001));
    show(after_kill => $r->{status}, retrieve => there({ ref => reference($made) }), upf => at_upf() == $held ? 'same' : 'fewer');
    # An Xn handover to the gNB 127.0.0.3. The new peer is written within a second or so.
    $r = ran_sends($s->{ref}, 'PATH_SWITCH_REQ', pack 'H*', '001f7f000003000500010002');
    my ($n4) = $s->{n4};
    run(3);
    kill_smf();
    open my $f, '<', $arg{state} or stop("no state file: $!");
    my $state = do { local $/; <$f> };
    show(path_switch => $r->{status}, tunnel => $n4->{far}{2}{peer}, state_file => $state =~ /\b127\.0\.0\.3\b/ ? 'new' : 'old');
}

# The state file on the volume over a long time, and when the pod is deleted. The UPF's sessions and the
# references of the sessions that were answered are kept beside it, for the next pod.
my $LARGE = "global:\n  max:\n    ue: 16000\n";
my @WITH_STATE = (ARGS => ['--state-file', $arg{state}]);
sub slurp { my ($path) = @_; open my $f, '<', $path or stop("$path: $!"); local $/; return scalar <$f> }
sub form { # of the state file: one document, or a log with a checksum before each line
    my $start = substr slurp($arg{state}), 0, 9;
    return $start =~ /^\s*\{/ ? 'document' : $start =~ /^[0-9a-f]{8}/ ? 'log' : 'unknown';
}
sub p95 { my @t = sort { $a <=> $b } @_; return $t[int(0.95 * @t) - 1] }
sub note_answers { # the reference of each answered create, in a file for the next pod
    open my $f, '>>', "$arg{state}.answered" or stop("$arg{state}.answered: $!");
    return sub { syswrite $f, reference($_[0]) . "\n" };
}
sub mean { my $sum = 0; $sum += $_ for @_; return $sum / @_ }

sub case_state_volume {
    start($LARGE);
    my $without = p95(map { many(100, 100) } 1 .. 3);
    kill_smf();
    restart_upf($upf{psa});
    $ue = 0;
    # A state file of an older SMF, with the ports of now, and the sessions of it at the UPF.
    my $old = slurp($arg{old});
    $old =~ s/\@(PCF|AMF|UPF)\@/$1 eq 'UPF' ? $upf{psa}{port} : $role{lc $1}{port}/ge;
    my $sessions = json($old)->{pfcpSessions};
    open my $f, '>', $arg{state} or stop("$arg{state}: $!");
    print $f $old;
    close $f;
    my @old = map { { ref => $_ } } sort keys %$sessions;
    open $f, '>', "$arg{state}.upf" or stop("$arg{state}.upf: $!");
    # The file has the SEIDs of the UPF. Those of the SMF follow from its first start and the number in the reference.
    print $f "$sessions->{ $_->{ref} } " . ((1 << 48) + ($_->{ref} =~ /^(\d+)/)[0]) . " none\n" for @old;
    close $f;
    open $f, '>', "$arg{state}.answered" or stop("$arg{state}.answered: $!");
    print $f "$_->{ref}\n" for @old;
    close $f;
    keep_upf($upf{psa}, "$arg{state}.upf");
    my $note = note_answers();
    start($LARGE, @WITH_STATE);
    show(old => scalar(@old), retrieve => join(',', map { there($_) } @old), live => join(',', map { lives($_) } @old), file => form());
    # Groups of 100 creates until the log is written whole, and five more.
    my $whole = sub { my @at = slurp("$arg{dir}/smf.log") =~ /SMF state: written whole in (\d+) ms/g; return @at };
    my $before = () = $whole->();
    my (@took, @write, $took_ms, $p95_whole);
    my ($groups, $more) = (0, 5);
    while ($groups < 100 && $more) {
        my ($sum, $count) = $WRITES->();
        my @times = many(100, 100, $note);
        printf STDERR "group %d p95 %.3f\n", $groups + 1, p95(@times);
        my ($sum2, $count2) = $WRITES->();
        ++$groups;
        my @at = $whole->();
        if (@at > $before) { ($before, $took_ms, $p95_whole) = (scalar(@at), $at[-1], p95(@times)); next }
        push @took, @times;
        push @write, ($sum2 - $sum) / ($count2 - $count) if $count2 ne 'none' && $count2 > $count;
        --$more if defined $took_ms;
    }
    my ($first, $last) = @write >= 10 ? (mean(@write[0 .. 4]), mean(@write[-5 .. -1])) : ();
    my $seconds = sub { defined $_[0] ? sprintf '%.3f', $_[0] : 'none' };
    show(creates => 100, control => $without < 0.5 ? 'valid' : 'too-slow', groups => $groups, p95_without => $seconds->($without), p95 => $seconds->(p95(@took)),
        first_writes => $seconds->($first), last_writes => $seconds->($last),
        grows => !defined $first ? 'unknown' : $last > 2 * $first + 0.02 ? 'yes' : 'no', failures => metric('smf_state_write_failures_total'));
    show(whole => defined $took_ms ? 'yes' : 'no', took_ms => $took_ms, p95 => $seconds->($p95_whole));
}

# The next step, after state-volume: creates until the pod is deleted. An answer is noted when it is there.
sub case_state_volume_load {
    keep_upf($upf{psa}, "$arg{state}.upf");
    start($LARGE, @WITH_STATE);
    my $note = note_answers();
    $ue = 40000; # not a UE of before
    my $n = 0;
    many(12000, 20, sub { $note->($_[0]); show(answered => $n) if ++$n == 300 });
    show(load => 'ended');
}

# In the next pod: each create that was answered is there.
sub case_state_volume_after {
    keep_upf($upf{psa}, "$arg{state}.upf");
    my @answered = map { { ref => $_ } } split /\n/, slurp("$arg{state}.answered");
    start($LARGE, @WITH_STATE);
    my @last = @answered > 20 ? @answered[-20 .. -1] : @answered;
    show(answered => scalar(@answered), missing => scalar(grep { there($_) ne '200' } @answered),
        live => scalar(grep { lives($_) eq '200' } @last), file => form());
    kill_smf();
    unlink map { "$arg{state}.$_" } qw(upf answered);
}

# Two UEs come and go, one with a SUPI and one with a PEI only. What the log has of them.
sub case_log_identities {
    my $log = "$arg{dir}/smf.log";
    my $from = -s $log // 0;
    start();
    my $s = session(3323, 5);
    pcf_notifies($s, 'terminate', { resourceUri => 'http://pcf/x', cause => 'UNSPECIFIED' });
    run(2);
    my $gone = release(session(3324, 5))->{status};
    my $emergency = answer(create(1, 5, requestType => 'INITIAL_EMERGENCY_REQUEST', dnn => 'sos', pei => 'imeisv-3540910000033230', supi => undef));
    run(1);
    open my $f, '<', $log or stop("no log: $!");
    seek $f, $from, 0;
    my @lines = <$f>;
    my %name = map { $_ => 1 } map { /\b(ue-[0-9a-f]{8})\b/g } @lines;
    show(released => $gone, emergency => outcome($emergency), supi => scalar(grep { /00101000000332[34]/ } @lines),
        pei => scalar(grep { /3540910000033230/ } @lines), names => scalar keys %name);
}

# Two EASDFs. When the session ends, the NRF prefers the one without its DNS context, and the other
# one is overloaded once.
sub case_dns_delete {
    my (%priority, @answers) = (easdf => 1, easdf2 => 2);
    for my $name (keys %priority) {
        role($name => sub { my ($r) = @_;
            return $r->{path} =~ m{/of-$name$} ? shift @answers // [204] : [404, { status => 404 }] if $r->{method} eq 'DELETE';
            return [201, { easdfIpv4Addr => '192.0.2.53' }, 'location', at($name) . "/neasdf-dnscontext/v1/dns-contexts/of-$name"];
        });
    }
    role(nrf => sub { my ($r) = @_;
        return [201, $r->{json}] if $r->{method} eq 'PUT';
        return [204] unless $r->{path} =~ m{/nf-instances\?};
        my %id = (easdf => '30500000-0000-4000-8000-000000000001', easdf2 => '30500000-0000-4000-8000-000000000002');
        my ($only) = $r->{path} =~ /target-nf-instance-id=([^&]+)/;
        my @listed = $r->{path} =~ /target-nf-type=EASDF/ ? grep { !$only || $only eq $id{$_} } sort { $priority{$a} <=> $priority{$b} } keys %id : ();
        return [200, { validityPeriod => 1, nfInstances => [map { {
            nfInstanceId => $id{$_}, nfType => 'EASDF', nfStatus => 'REGISTERED', priority => $priority{$_},
            ipv4Addresses => ['127.0.0.1'], nfServices => [{ serviceInstanceId => 'a', serviceName => 'neasdf-dnscontext',
                scheme => 'http', nfServiceStatus => 'REGISTERED', versions => [{ apiVersionInUri => 'v1', apiFullVersion => '1.0.0' }],
                ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{$_}{port} }] }] } } @listed] }];
    });
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n", SMF_EASDF => 1, SMF_EASDF_EDGE_FQDN => '*.edge.example.com');
    my $count = sub { my ($method) = @_;
        return join '/', map { scalar grep { $_->{method} eq $method } seen($_, qr{/dns-contexts}) } qw(easdf easdf2);
    };
    my $s = session(3050, 5);
    show(created => $count->('POST'));
    %priority = (easdf => 2, easdf2 => 1);
    @answers = ([503]);
    my $r = release($s);
    run(5, sub { $count->('DELETE') ne '0/0' });
    show(release => $r->{status}, deletes => $count->('DELETE'));
    # The SMF tries again every 30 s.
    run(70, sub { $count->('DELETE') eq '2/0' });
    show(again => $count->('DELETE'));
}

# An EASDF that knows only the bodies of TS 29.556, and tells of a DNS response.
sub dns_of { # the DNS servers in an accept, container 000DH of the IE 7BH
    my ($call) = @_;
    my ($epco) = ($call->{part}{n1SmMsg} // '') =~ m{\x7B\x00.\x80((?:\x00\x0D\x04.{4})+)}s or return 'none';
    return join ',', map { inet_ntoa(substr $_, 3) } unpack '(a7)*', $epco;
}
sub case_edge_dns {
    my ($contexts, $notify, $refuse) = 0;
    role(easdf => sub { my ($r) = @_;
        return [204] if $r->{method} eq 'DELETE';
        my $b = $r->{json};
        my @rules = values %{ $b->{dnsRules} || {} };
        my $standard = !$b->{supi} && $b->{dnn} && $b->{sNssai}{sst} && $b->{ueIpv4Addr} && $b->{notifyUri} && @rules
            && !grep { !$_->{dnsRspMdtList} || !grep { $_->{applyAction} eq 'REPORT' } values %{ $_->{actionList} } } @rules;
        return [400, { status => 400, cause => 'MANDATORY_IE_MISSING' }] if $refuse || !$standard;
        $notify = $b->{notifyUri};
        return [201, { easdfIpv4Addr => '192.0.2.53' }, 'location', at('easdf') . '/neasdf-dnscontext/v1/dns-contexts/' . ++$contexts];
    });
    role(nrf => sub { my ($r) = @_;
        return [201, $r->{json}] if $r->{method} eq 'PUT';
        return [204] unless $r->{path} =~ m{/nf-instances\?};
        return [200, { validityPeriod => 1, nfInstances => [$r->{path} !~ /target-nf-type=EASDF/ ? () : {
            nfInstanceId => '33260000-0000-4000-8000-000000000001', nfType => 'EASDF', nfStatus => 'REGISTERED',
            ipv4Addresses => ['127.0.0.1'], nfServices => [{ serviceInstanceId => 'a', serviceName => 'neasdf-dnscontext',
                scheme => 'http', nfServiceStatus => 'REGISTERED', versions => [{ apiVersionInUri => 'v1', apiFullVersion => '1.0.0' }],
                ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{easdf}{port} }] }] }] }];
    });
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n  dns:\n    - 198.51.100.53\n", SMF_EASDF => 1, SMF_EASDF_EDGE_FQDN => '*.edge.example.com');
    my $tell = sub { my ($report) = @_;
        return 'none' unless $notify;
        my $a = ask('POST', $notify, { eventreportList => [{ timestamp => '2026-01-01T00:00:00Z', dnsRuleId => 1, %$report }] });
        return join '/', $a->{status}, $a->{json}{cause} // ();
    };
    my $response = { dnsRspReport => { fqdn => 'vr.edge.example.com', easIpv4Addresses => ['192.0.2.80'] } };
    my $s = session(3326, 5);
    show(contexts => $contexts, dns => dns_of($s->{made}), report => $tell->($response), wrong => $tell->({ timestamp => undef }));
    release($s);
    run(5, sub { grep { $_->{method} eq 'DELETE' } seen('easdf', qr/./) });
    show(deleted => scalar(grep { $_->{method} eq 'DELETE' && $_->{path} =~ m{/dns-contexts/1$} } seen('easdf', qr/./)), late_report => $tell->($response));
    $refuse = 1;
    show(refused_dns => dns_of(session(3327, 5)->{made}));
}

# The PCF gives a limit for a session. The UPF counts, and the PCF is overloaded at the first report.
sub case_usage {
    $pcf_decision = decision(50, 100);
    $pcf_decision->{sessRules}{s1}{refUmData} = 'month';
    $pcf_decision->{umDecs} = { month => { umId => 'month', volumeThreshold => 5000 } };
    $pcf_decision->{policyCtrlReqTriggers} = ['US_RE'];
    my @answers = ([503], [200, { umDecs => { month => { umId => 'month', volumeThreshold => 3000 } } }]);
    role(pcf => sub { my ($r) = @_; return ($r->{path} =~ m{/update$} ? shift @answers : undef) // pcf($r) });
    start();
    my $s = session(3157, 5);
    my $features = (map { $_->{json}{suppFeat} } seen('pcf', qr{/sm-policies$}))[0];
    # Each URR but the session's own one: its volume threshold.
    my $urrs = sub { my (%urr) = ();
        for my $n4 (got('psa', 50), got('psa', 52)) {
            for my $urr (map { ies($_) } @{ $n4->{ie}{6} || [] }, @{ $n4->{ie}{13} || [] }) {
                $urr{ unpack 'N', $urr->{81}[0] } = unpack 'xQ>', $urr->{31}[0] if $urr->{31};
            }
        }
        delete $urr{1};
        return %urr;
    };
    my ($urr, $threshold) = $urrs->();
    show(features => $features, threshold => $threshold);
    $urr //= 257;
    # A Usage Report with so many octets downlink, as an IE of a report or of the deletion's answer.
    my $usage = sub { my ($type, $n, $octets) = @_;
        return ie($type, ie(81, pack 'N', $urr), ie(104, pack 'N', $n), ie(63, "\2\0\0"), ie(66, pack 'CQ>Q>', 5, $octets, $octets));
    };
    my $told = sub { my ($op) = @_; # the octets in the PCF's requests, in order
        return join(',', map { map { $_->{volUsage} // 0 } @{ $_->{json}{accuUsageReports} || [] } } seen('pcf', qr{/$op$})) || 'none';
    };
    # The second time it is the same report again.
    for (1 .. 2) {
        $upf{psa}{socket}->send(pfcp(56, $s->{n4}{cp}, $next_seq++, ie(39, "\2") . $usage->(80, 0, 5100)), 0, $upf{psa}{smf});
        run(4);
    }
    my %now = $urrs->();
    show(reported => $told->('update'), next_threshold => $now{$urr});
    $upf{psa}{last_usage} = $usage->(79, 1, 700);
    release($s);
    run(15, sub { seen('pcf', qr{/delete$}) });
    show(rest => $told->('delete'));
}

# A PCC rule for all traffic, charged offline with rating group 10.
sub charged_rule {
    $pcf_decision = { %$pcf_decision, pccRules => { p1 => { pccRuleId => 'p1', precedence => 200, refQosData => ['q1'], refChgData => ['c1'],
            flowInfos => [{ flowDescription => 'permit out ip from any to assigned', flowDirection => 'BIDIRECTIONAL' }] } },
        qosDecs => { q1 => { qosId => 'q1', defQosFlowIndication => \'true' } },
        chgDecs => { c1 => { chgId => 'c1', ratingGroup => 10, meteringMethod => 'VOLUME', offline => \'true', online => \'false' } } };
}
sub chfs_at_nrf { # NAME => its chfInfo, the best one first
    my %info = @_;
    role(nrf => sub { my ($r) = @_;
        return [201, $r->{json}] if $r->{method} eq 'PUT';
        return [204] unless $r->{path} =~ m{/nf-instances\?};
        my @chfs = $r->{path} =~ /target-nf-type=CHF/ ? sort keys %info : ();
        return [200, { validityPeriod => 3600, nfInstances => [map { {
            nfInstanceId => '27370000-0000-4000-8000-00000000000' . (/(\d)/ ? $1 : 1), nfType => 'CHF', nfStatus => 'REGISTERED',
            priority => /(\d)/ ? 2 : 1, ipv4Addresses => ['127.0.0.1'], chfInfo => $info{$_},
            nfServices => [{ serviceInstanceId => 'a', serviceName => 'nchf-convergedcharging', scheme => 'http',
                nfServiceStatus => 'REGISTERED', versions => [{ apiVersionInUri => 'v3', apiFullVersion => '3.0.0' }],
                ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{$_}{port} }] }] } } @chfs] }];
    });
}
# Two CHFs at the NRF: the first serves other subscribers.
sub case_charging {
    charged_rule();
    my ($charged, @answers) = (0);
    role($_ => sub { my ($r) = @_;
        my $answer = $r->{path} =~ m{/update$} && shift @answers;
        return $answer if $answer;
        return [201, {}, 'location', "/nchf-convergedcharging/v3/chargingdata/" . ++$charged] if $r->{path} =~ m{/chargingdata$};
        return $r->{path} =~ m{/update$} ? [200, {}] : [204];
    }) for qw(chf chf2);
    my %info = (chf => { supiRangeList => [{ start => '001010000009000', end => '001010000009999' }] },
        chf2 => { plmnRangeList => [{ start => \'"00101"', end => \'"00101"' }] });
    chfs_at_nrf(%info);
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n  charging:\n    volume_limit_bytes: 5000\n");
    # The requests of a UE at the CHFs: how each member of them was, in order.
    my $told = sub { my ($ue, $op, $what) = @_;
        return join(',', map { $what->($_->{json}) // 'none' } grep { ($_->{json}{subscriberIdentifier} // '') eq imsi($ue) }
            seen('chf2', qr{/$op$})) || 'none';
    };
    my $number = sub { $_[0]{invocationSequenceNumber} };
    my $used = sub { my ($body) = @_; # GROUP:OCTETS:TRIGGER of each container
        return join '+', map { my $u = $_; map { "$u->{ratingGroup}:$_->{totalVolume}:$_->{triggers}[0]{triggerType}" } @{ $u->{usedUnitContainer} || [] } }
            @{ $body->{multipleUnitUsage} || [] };
    };
    my $s = session(2737, 5);
    run(5, sub { seen('chf2', qr{/chargingdata$}) });
    my %urr; # by whether it has a volume threshold
    for (map { ies($_) } map { @{ $_->{ie}{6} || [] } } got('psa', 50), got('psa', 52)) {
        my $id = unpack 'N', $_->{81}[0];
        $urr{ $_->{31} ? 'limit' : 'traffic' } = $id if $id != 1;
    }
    show(create => $told->(2737, 'chargingdata', $number), other_chf => scalar(() = seen('chf', qr{/chargingdata$})),
        dnn => $told->(2737, 'chargingdata', sub { $_[0]{pDUSessionChargingInformation}{pduSessionInformation}{dnnId} }), urrs => scalar keys %urr);
    my $usage = sub { my ($type, $urr, $n, $octets) = @_;
        return ie($type, ie(81, pack 'N', $urr // 257), ie(104, pack 'N', $n), ie(63, "\2\0\0"), ie(66, pack 'CQ>Q>', 5, $octets, $octets));
    };
    # The volume limit: the SMF asks for the counters. The CHF does not take the first update.
    @answers = ([503]);
    $upf{psa}{queried} = $usage->(78, $urr{traffic}, 0, 5100);
    $upf{psa}{socket}->send(pfcp(56, $s->{n4}{cp}, $next_seq++, ie(39, "\2") . $usage->(80, $urr{limit}, 0, 5100)), 0, $upf{psa}{smf});
    run(8, sub { 2 == seen('chf2', qr{/update$}) });
    delete $upf{psa}{queried};
    show(update => $told->(2737, 'update', $number), again => $told->(2737, 'update', sub { $_[0]{retransmissionIndicator} ? 'yes' : 'no' }),
        used => $told->(2737, 'update', $used));
    # No CHF answers: the session is there as before, and the CHF hears of it later.
    gone($_) for qw(chf chf2);
    my $since = now;
    my $made = answer(create(2738, 5));
    my $slow = now - $since < 2 ? 'no' : 'yes';
    run(2);
    back($_) for qw(chf chf2);
    run(15, sub { $told->(2738, 'chargingdata', $number) ne 'none' });
    show(down => outcome($made), slow => $slow, create => $told->(2738, 'chargingdata', $number));
    $upf{psa}{last_usage} = $usage->(79, $urr{traffic}, 1, 700);
    release($s);
    run(15, sub { seen('chf2', qr{/release$}) });
    show(release => $told->(2737, 'release', $number), used => $told->(2737, 'release', $used));
}

# The first CHF goes away: the other one goes on with the session. Then that one does too, the
# session ends, and the SMF is killed and started before a CHF is back.
sub case_charging_kept {
    charged_rule();
    role($_ => sub { my ($r) = @_;
        return [201, { sessionFailover => 'FAILOVER_SUPPORTED' }, 'location', '/nchf-convergedcharging/v3/chargingdata/1'] if $r->{path} =~ m{/chargingdata$};
        return $r->{path} =~ m{/update$} ? [200, {}] : [204];
    }) for qw(chf chf2);
    chfs_at_nrf(chf => undef, chf2 => undef);
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n  charging:\n    volume_limit_bytes: 5000\n",
        ARGS => ['--state-file', $arg{state}]);
    my $usage = sub { my ($type, $urr, $n, $octets) = @_;
        return ie($type, ie(81, pack 'N', $urr // 257), ie(104, pack 'N', $n), ie(63, "\2\0\0"), ie(66, pack 'CQ>Q>', 5, $octets, $octets));
    };
    my $told = sub { my ($name, $op, $what) = @_;
        return join(',', map { $what->($_->{json}) } seen($name, qr{/chargingdata/1/$op$})) || 'none';
    };
    my $again = sub { $_[0]{retransmissionIndicator} ? 'yes' : 'no' };
    my $used = sub { join '+', map { my $u = $_; map { "$u->{ratingGroup}:$_->{totalVolume}" } @{ $u->{usedUnitContainer} || [] } }
        @{ $_[0]{multipleUnitUsage} || [] } };
    my $s = session(2737, 5);
    run(5, sub { seen('chf', qr{/chargingdata$}) });
    run(1);
    my %urr;
    for (map { ies($_) } map { @{ $_->{ie}{6} || [] } } got('psa', 50), got('psa', 52)) {
        my $id = unpack 'N', $_->{81}[0];
        $urr{ $_->{31} ? 'limit' : 'traffic' } = $id if $id != 1;
    }
    gone('chf');
    $upf{psa}{queried} = $usage->(78, $urr{traffic}, 0, 5100);
    $upf{psa}{socket}->send(pfcp(56, $s->{n4}{cp}, $next_seq++, ie(39, "\2") . $usage->(80, $urr{limit}, 0, 5100)), 0, $upf{psa}{smf});
    run(25, sub { seen('chf2', qr{/update$}) });
    delete $upf{psa}{queried};
    show(moved => $told->('chf2', 'update', $used), created => scalar(() = seen('chf2', qr{/chargingdata$})));
    # Only once the SMF has the answer: before, it still holds the Update and not the Termination when it is killed.
    run(10, sub { slurp("$arg{dir}/smf.log") =~ /: Update \d+ taken by the CHF/ });
    gone('chf2');
    $upf{psa}{last_usage} = $usage->(79, $urr{traffic}, 1, 700);
    release($s);
    run(4);
    kill_smf();
    launch();
    run(2);
    back('chf2');
    run(20, sub { seen('chf2', qr{/release$}) });
    show(kept => $told->('chf2', 'release', $used), again => $told->('chf2', 'release', $again));
}

# Online traffic: the UPF stops it until the CHF gives a quota, and after a quota is used up and
# the CHF gives no other one.
sub case_charging_online {
    charged_rule();
    @{ $pcf_decision->{chgDecs}{c1} }{qw(offline online)} = (\'false', \'true');
    my %of = (ratingGroup => 10);
    role(chf => sub { my ($r) = @_;
        return [201, { multipleUnitInformation => [{ %of, resultCode => 'SUCCESS', grantedUnit => { totalVolume => 5000 },
            volumeQuotaThreshold => 1000 }] }, 'location', '/nchf-convergedcharging/v3/chargingdata/1'] if $r->{path} =~ m{/chargingdata$};
        return $r->{path} =~ m{/update$} ? [200, { multipleUnitInformation => [{ %of, resultCode => 'QUOTA_LIMIT_REACHED' }] }] : [204];
    });
    chfs_at_nrf(chf => undef);
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n");
    my $s = session(2737, 5);
    my ($gate, $traffic); # the URR with a quota, and that of the usage
    my $quotas = sub { # the volume quotas that the UPF got, in order
        my @got;
        for my $urr (map { ies($_) } map { (@{ $_->{ie}{6} || [] }, @{ $_->{ie}{13} || [] }) } got('psa', 50), got('psa', 52)) {
            my $id = unpack 'N', $urr->{81}[0];
            if ($urr->{73}) { $gate = $id; push @got, unpack 'x Q>', $urr->{73}[0] }
            elsif ($id != 1 && !$urr->{31}) { $traffic = $id }
        }
        return join(',', @got) || 'none';
    };
    run(5, sub { $quotas->() =~ /,/ });
    my $asks = sub { my ($op) = @_;
        my @all = map { @{ $_->{json}{multipleUnitUsage} || [] } } seen('chf', qr{/$op$});
        return join(',', map { $_->{requestedUnit} ? 'yes' : 'no' } @all) || 'none';
    };
    show(create_asks => $asks->('chargingdata'), quotas => $quotas->());
    my $usage = sub { my ($type, $urr, $n, $octets, $why) = @_;
        return ie($type, ie(81, pack 'N', $urr // 257), ie(104, pack 'N', $n), ie(63, $why), ie(66, pack 'CQ>Q>', 5, $octets, $octets));
    };
    $upf{psa}{queried} = $usage->(78, $traffic, 0, 5000, "\x80\0\0");
    $upf{psa}{socket}->send(pfcp(56, $s->{n4}{cp}, $next_seq++, ie(39, "\2") . $usage->(80, $gate, 0, 5000, "\0\1\0")), 0, $upf{psa}{smf});
    run(8, sub { seen('chf', qr{/update$}) });
    delete $upf{psa}{queried};
    run(5, sub { $quotas->() =~ /,.*,/ });
    my @used = map { my $u = $_; map { "$u->{ratingGroup}:$_->{totalVolume}:$_->{triggers}[0]{triggerType}:$_->{quotaManagementIndicator}" }
        @{ $u->{usedUnitContainer} || [] } } map { @{ $_->{json}{multipleUnitUsage} || [] } } seen('chf', qr{/update$});
    show(used => join(',', @used) || 'none', asks => $asks->('update'), quotas => $quotas->());
    release($s);
}

sub case_pcf_choice {
    my %serves = (pcf => ['ims'], pcf2 => ['internet']); # the first has the better priority
    my $nrf = 200;
    role(pcf2 => \&pcf);
    role(nrf => sub { my ($r) = @_;
        return [201, $r->{json}] if $r->{method} eq 'PUT';
        return [204] unless $r->{path} =~ m{/nf-instances\?};
        return [200, { validityPeriod => 3600, nfInstances => [] }] unless $r->{path} =~ /target-nf-type=PCF/;
        return [$nrf, { status => $nrf }] if $nrf != 200;
        return [200, { validityPeriod => 3600, nfInstances => [map { {
            nfInstanceId => '27250000-0000-4000-8000-00000000000' . (/(\d)/ ? $1 : 1), nfType => 'PCF', nfStatus => 'REGISTERED',
            priority => /(\d)/ ? 2 : 1, ipv4Addresses => ['127.0.0.1'], pcfInfo => { dnnList => $serves{$_} },
            nfServices => [{ serviceInstanceId => 'a', serviceName => 'npcf-smpolicycontrol', scheme => 'http',
                nfServiceStatus => 'REGISTERED', versions => [{ apiVersionInUri => 'v1', apiFullVersion => '1.0.0' }],
                ipEndPoints => [{ ipv4Address => '127.0.0.1', port => $role{$_}{port} }] }] } } sort keys %serves] }];
    });
    start("    client:\n      nrf:\n        - uri: @{[at('nrf')]}\n", PCF_URI => undef);
    my $try = sub { my ($ue, %more) = @_; # the outcome, and how many requests each PCF got
        my $since = now;
        my $made = answer(create($ue, 5, %more));
        return (outcome($made), join '/', map { scalar(() = seen($_, qr{/sm-policies$}, $since)) } qw(pcf pcf2));
    };
    my ($internet, $at) = $try->(1);
    my ($ims, $at_ims) = $try->(2, dnn => 'ims');
    show(internet => $internet, at => $at, ims => $ims, at_ims => $at_ims);
    $nrf = 503;
    my ($known, $at_known) = $try->(3);
    my ($unknown, $at_unknown) = $try->(4, dnn => 'other');
    show(nrf => 'fails', known => $known, at => $at_known, unknown => $unknown, at_unknown => $at_unknown);
    $nrf = 200;
    my ($none, $at_none) = $try->(5, dnn => 'other');
    show(none => $none, at_none => $at_none);
    my @answers = ([503]);
    role(pcf2 => sub { my ($r) = @_; return ($r->{path} =~ m{/sm-policies$} ? shift @answers : undef) // pcf($r) });
    my ($busy, $at_busy) = $try->(6);
    @answers = ([500], [500]);
    my ($broken, $at_broken) = $try->(7);
    @answers = ([403, { status => 403, cause => 'POLICY_CONTEXT_DENIED' }]);
    my ($denied, $at_denied) = $try->(8);
    show(busy => $busy, at_busy => $at_busy, broken => $broken, at_broken => $at_broken, denied => $denied, at_denied => $at_denied);
}

sub case_pcf_busy {
    my @answers;
    role(pcf => sub { my ($r) = @_; return ($r->{path} =~ m{/sm-policies$} ? shift @answers : undef) // pcf($r) });
    start();
    @answers = map { [503, { status => 503, cause => 'NF_CONGESTION' }, 'retry-after', 20] } 1 .. 4;
    my $made = answer(create(1, 5));
    # The back-off timer (TS 24.008 table 10.5.163a): 3 is a unit of 2 s, 4 of 30 s, 5 of 1 min.
    my ($timer) = ($made->{part}{n1SmMsg} // '') =~ /\x37\x01(.)/s;
    my $secs = defined $timer ? { 3 => 2, 4 => 30, 5 => 60 }->{ ord($timer) >> 5 } // 600 : 0;
    $secs *= ord($timer) & 31 if $secs;
    show(busy => outcome($made), wait => $secs, asked => scalar(() = seen('pcf', qr{/sm-policies$})), upf => at_upf());
    @answers = ();
    run(20);
    show(after => outcome(answer(create(1, 5))));
}

sub case_default_qos {
    my $sm = { internet => dnn('IPV4', 30, 60) };
    role(udm => udm(\$sm));
    my $qos = sub { my ($q) = @_; return $q ? "$q->{'5qi'}/$q->{arp}{priorityLevel}/$q->{arp}{preemptCap}" : 'none' };
    # The PCF authorises what is subscribed.
    role(pcf => sub { my ($r) = @_;
        return pcf($r) unless $r->{path} =~ m{/update$} && $r->{json}{subsDefQos};
        return [200, { sessRules => { s1 => { sessRuleId => 's1', authDefQos => $r->{json}{subsDefQos} } } }];
    });
    start('', with_udm());
    my $s = session(1, 5);
    show(create => join ',', map { $qos->($_->{json}{subsDefQos}) } seen('pcf', qr{/sm-policies$}));
    $sm->{internet}{'5gQosProfile'} = { '5qi' => 8, arp => { priorityLevel => 5, preemptCap => 'MAY_PREEMPT', preemptVuln => 'PREEMPTABLE' } };
    my $since = now;
    my $told = sdm_changes($s);
    run(5, sub { to_ue(1, $since) });
    my @updates = seen('pcf', qr{/update$}, $since);
    show(notified => $told->{status}, triggers => join(',', map { @{ $_->{json}{repPolicyCtrlReqTriggers} } } @updates) || 'none',
        subscribed => join(',', map { $qos->($_->{json}{subsDefQos}) } @updates) || 'none', command => scalar(() = to_ue(1, $since)));
    # The same again is no change.
    $since = now;
    $told = sdm_changes($s);
    run(2);
    show(again => $told->{status}, updates => scalar(() = seen('pcf', qr{/update$}, $since)));
}

sub case_gbr_default {
    my %rates = (gbrUl => '1 Mbps', gbrDl => '2 Mbps', maxbrUl => '3 Mbps', maxbrDl => '4 Mbps');
    my $qos = {};
    role(pcf => sub { my ($r) = @_;
        my $answer = pcf($r);
        if ($answer->[0] == 201) {
            my $decision = decision(30, 60);
            $decision->{sessRules}{s1}{authDefQos} = { %{ $decision->{sessRules}{s1}{authDefQos} }, %$qos };
            $answer->[1] = $decision;
        }
        return $answer;
    });
    # The QERs of PDR 1, and whether the gNB and the UE are told the four rates of a GBR flow.
    my $flow = sub { my ($s) = @_;
        my ($n4, $made) = ($s->{n4}, $s->{made});
        my $upf = join '-', map { my $q = $n4->{qer}{$_}; "$_:$q->{mbr}:" . ($q->{gbr} // 'none') } @{ $n4->{pdr}{1} };
        my $gnb = unpack 'H*', $made->{part}{n2SmInfo};
        my $ue = unpack('H*', $made->{part}{n1SmMsg}) =~ /0101(..)0203060001030306000204030600030503060004/ ? hex $1 : 'none';
        return (upf => $upf, gnb => (4 == grep { $gnb =~ /$_/ } qw(0f4240 1e8480 2dc6c0 3d0900)) ? 'rates' : 'none', ue => $ue);
    };
    start();
    show(pcf => 9, $flow->(session(1, 5, dnn => 'xr')));
    $qos = { '5qi' => 1, %rates };
    show(pcf => 1, $flow->(session(2, 5)));
    $qos = { '5qi' => 1 };
    my $since = now;
    my $made = answer(create(3, 5));
    run(5, sub { seen('pcf', qr{/delete$}, $since) });
    show(rates => 'none', session => outcome($made), policy => (() = seen('pcf', qr{/delete$}, $since)) ? 'deleted' : 'kept');
    kill_smf();
    start("  policy:\n    gbr_default_flows:\n      - {dnn: xr, five_qi: 87, gfbr_ul: 1 Mbps, gfbr_dl: 2 Mbps, mfbr_ul: 3 Mbps, mfbr_dl: 4 Mbps}\n", PCF_URI => undef);
    show(configured => 'xr', $flow->(session(4, 5, dnn => 'xr')));
    show(configured => 'xr', dnn => 'internet', $flow->(session(5, 5)));
}

# GTPv2-C IEs (TS 29.274 §8.2.1): { "TYPE.INSTANCE" => [value, ...] }
sub gtp_ies {
    my ($d) = @_;
    my ($at, %ie) = 0;
    while ($at + 4 <= length $d) {
        my ($t, $l, $i) = unpack "x${at}CnC", $d;
        push @{ $ie{"$t.$i"} }, substr $d, $at + 4, $l;
        $at += 4 + $l;
    }
    return \%ie;
}
sub case_eps_move {
    my $ebi = 6;
    my $others = $role{amf}{answer};
    role(amf => sub { my ($r) = @_;
        return $others->($r) unless $r->{path} =~ m{/assign-ebi$};
        return [200, { pduSessionId => $r->{json}{pduSessionId}, assignedEbiList => $ebi && $r->{json}{arpList}
            ? [{ epsBearerId => $ebi, arp => $r->{json}{arpList}[0] }] : [] }];
    });
    my $f_teid = sub { my ($v) = @_; # INTERFACE-TYPE:ADDRESS, and `teid0` for the reserved TEID
        return 'none' unless defined $v && length $v == 9;
        my ($flags, $teid) = unpack 'CN', $v;
        return ($flags & 0x3F) . ':' . inet_ntoa(substr $v, 5) . ($teid ? '' : ':teid0');
    };
    my $retrieve = sub { my ($s, $body) = @_;
        my $r = ask('POST', "/nsmf-pdusession/v1/sm-contexts/$s->{ref}/retrieve", $body);
        my $text = $r->{json}{ueEpsPdnConnection};
        return ($r, undef) unless defined $text;
        (my $uu = $text) =~ tr{A-Za-z0-9+/}{ -_}; # base64 to the alphabet of `unpack 'u'`
        $uu =~ s/=+$//;
        return ($r, join '', map { unpack 'u', chr(32 + int(length($_) * 3 / 4)) . $_ } $uu =~ /(.{1,60})/g);
    };
    start("  gtpc:\n    server:\n      - address: 127.0.0.1\n        port: " . ($arg{pfcp} + 1) . "\n", SMF_EPS_INTERWORKING => 1);
    my $s = session(1, 5);
    my ($r, $container) = $retrieve->($s, { smContextType => 'EPS_PDN_CONNECTION' });
    my $pdn = gtp_ies(gtp_ies($container // '')->{'109.0'}[0] // '');
    my $bearer = gtp_ies($pdn->{'93.0'}[0] // '');
    my $octet = sub { my ($v, $at) = @_; return defined $v && length $v > $at ? ord substr $v, $at : 'none' };
    my $apn = $pdn->{'71.0'} ? join '.', unpack '(C/a)*', $pdn->{'71.0'}[0] : 'none';
    my $ue = $pdn->{'74.0'} ? inet_ntoa($pdn->{'74.0'}[0]) : 'none';
    my $ambr = $pdn->{'72.0'} ? join '/', unpack 'NN', $pdn->{'72.0'}[0] : 'none';
    show(status => $r->{status}, apn => $apn, ebi => $octet->($pdn->{'73.0'}[0], 0), ue => $ue eq $s->{n4}{ue} ? 'same' : $ue,
        pgw_c => $f_teid->($pdn->{'87.0'}[0]), ambr => $ambr);
    show(bearer => $octet->($bearer->{'73.0'}[0], 0), qci => $octet->($bearer->{'80.0'}[0], 1),
        sgw => $f_teid->($bearer->{'87.0'}[0]), pgw_u => $f_teid->($bearer->{'87.1'}[0]));
    ($r) = $retrieve->($s, { smContextType => 'EPS_PDN_CONNECTION', notToTransferEbiList => [6] });
    show(kept_back => $r->{status}, cause => $r->{json}{cause});
    $ebi = undef;
    ($r, $container) = $retrieve->(session(2, 5), {});
    show(ebi => 'none', status => $r->{status}, octets => length($container // ''));
}

# ICMPv6 (RFC 4443) in its IPv6 packet, with the hop limit of Neighbor Discovery.
sub icmp6 { my ($from, $to, $body) = @_; # the addresses in hex
    my $sum = 0;
    $sum += $_ for unpack 'n*', pack('H32H32NN', $from, $to, length $body, 58) . $body;
    $sum = ($sum & 0xFFFF) + ($sum >> 16) while $sum > 0xFFFF;
    substr $body, 2, 2, pack 'n', ~$sum & 0xFFFF;
    return pack('NnCCH32H32', 6 << 28, length $body, 58, 255, $from, $to) . $body;
}
# The UPF here sends what is for the SMF on its tunnel, as upfd does. At the end it is one that
# loses that, as an upfd of before #2668, and then a newer one again.
sub case_ipv6 {
    my $u = $upf{psa};
    n3($u, '127.0.0.2');
    my %type = (ipv4 => 1, ipv6 => 2, ipv4v6 => 3, unstructured => 4, ethernet => 5);
    my %name = reverse %type;
    my $works = sub { metric("smf_upf_cp_tunnel_works{upf=\"127.0.0.1:$u->{port}\"}") };
    my $settled = sub { my ($to, $secs) = @_; run($secs, sub { $works->() eq $to && !at_upf() }); $works->() };
    my $asks = sub { my ($ue, $type, %more) = @_; # the answer, the type in it, and its cause
        my $c = answer(create($ue, 5, n1 => n1(5, 1, 0xC1, 0xFF, 0xFF, 0x90 | $type{$type}), %more));
        my ($kind, $cause) = ('none', 'none');
        if ($c->{status} eq '201') {
            my ($selected, undef, undef, $rest) = unpack 'x4C n/a C/a a*', $c->{part}{n1SmMsg};
            ($kind) = $name{ $selected & 7 };
            $cause = ord substr $rest, 1 if ord $rest == 0x59;
        }
        my ($n4) = sort { $b->{up} <=> $a->{up} } values %{ $u->{session} };
        return ({ ue => $ue, ref => reference($c), n4 => $n4 }, asked => $type, answer => outcome($c), type => $kind, cause => $cause);
    };
    my $forms = sub { my ($s) = @_; # which addresses the PCF and the UPF have
        my ($policy) = map { $_->{json} } grep { $_->{json}{supi} eq imsi($s->{ue}) } seen('pcf', qr{/sm-policies$});
        my $n4 = $s->{n4} || {};
        my ($prefix, $length) = split m{/}, $policy->{ipv6AddressPrefix} // '';
        # The address before `::` in hex. The pool here is a /48, so it has four groups at most.
        my $hex = join '', map { sprintf '%04x', hex } split /:/, ($prefix // '') =~ s/::$//r;
        $hex .= '0' x (16 - length $hex) if length $hex;
        return (pcf => join('+', $policy->{ipv4Address} ? 'ipv4' : (), $length ? "ipv6/$length" : ()) || 'none',
            upf => join('+', $n4->{ue} ? 'ipv4' : (), $n4->{prefix} ? 'ipv6' : ()) || 'none',
            prefix => !$n4->{prefix} ? 'none' : $n4->{prefix} eq $hex && $hex =~ /^20010db80045/ ? 'same' : 'other');
    };
    my $router = sub { my ($s, $since) = @_; # the Router Advertisements to the UE, on the gNB's tunnel
        my $gnb = 0x20000 + $s->{ue} . ':127.0.0.1';
        my @ra = grep { $_->{at} >= $since && $_->{peer} eq $gnb && ord(substr $_->{packet}, 40) == 134 } @{ $u->{to_gnb} || [] };
        my $p = @ra ? $ra[0]{packet} : '';
        return (advertised => scalar @ra, hops => $p ? ord substr $p, 7 : 'none',
            of => !$p ? 'none' : $p =~ /\x03\x04\x40\x40.{12}(.{8})\0{8}/s && unpack('H16', $1) eq ($s->{n4}{prefix} // '') ? 'its_prefix' : 'another');
    };
    my $replaced = sub { restart_upf($u); $asks->(8, 'ipv4') }; # the SMF hears of it by its next request
    my $activate = sub { my ($s) = @_;
        ran_sends($s->{ref}, 'PDU_RES_SETUP_RSP', setup_response(0x20000 + $s->{ue})) if $s->{ref};
        run(1);
    };
    start("  session:\n    - subnet: 10.45.0.0/16\n    - subnet: 2001:db8:45::/48\n  gtpu:\n    server:\n      - address: 127.0.0.1\n"
        . "  pdu_session_types:\n    - dnn: internet\n      allowed: [IPV4V6]\n");
    show(tunnel => $settled->(1, 20), sessions => at_upf());
    my ($s, @answer) = $asks->(1, 'ipv6');
    show(@answer, $forms->($s));
    my $since = now;
    $activate->($s);
    show(by_itself => 'yes', $router->($s, $since));
    $since = now;
    my ($smf) = map { $_->{peer} } grep { ($_->{to} // 0) == 3 && $_->{peer} } values %{ $s->{n4}{far} || {} };
    if ($smf) {
        g_pdu($u, $smf, icmp6('fe80' . '0' x 27 . '2', 'ff02' . '0' x 27 . '2', "\x85" . "\0" x 7));
        g_pdu($u, $smf, "\x60" . "\0" x 30);
        run(1);
    }
    show(solicited => $smf ? 'yes' : 'no', $router->($s, $since));
    my $first = $s->{n4}{prefix};
    release($s) if $s->{ref};
    ($s, @answer) = $asks->(2, 'ipv4v6');
    show(@answer, $forms->($s), again => $first && ($s->{n4}{prefix} // '') eq $first ? 'yes' : 'no');
    (undef, @answer) = $asks->(3, 'ipv4v6', dnn => 'ims');
    show(dnn => 'ims', @answer);
    (undef, @answer) = $asks->(4, 'ipv6', dnn => 'ims');
    show(dnn => 'ims', @answer);
    (undef, @answer) = $asks->(9, 'ethernet');
    show(@answer);
    (undef, @answer) = $asks->(10, 'unstructured', dnn => 'ims');
    show(dnn => 'ims', @answer);
    $u->{loses} = 1;
    $replaced->();
    show(older_upf => $settled->(0, 60));
    (undef, @answer) = $asks->(5, 'ipv6');
    show(@answer);
    (undef, @answer) = $asks->(6, 'ipv4v6');
    show(@answer);
    $u->{loses} = 0;
    $replaced->();
    show(newer_upf => $settled->(1, 60));
    (undef, @answer) = $asks->(7, 'ipv6');
    show(@answer);
}

# The subscription has a MAC address for the DNN and the configuration a VLAN. The UPF forwards
# frames, then not those of the DNN, and in the end none.
sub case_ethernet {
    my $u = $upf{psa};
    $u->{frames} = 1;
    my $mac = '02-00-00-00-00-0A';
    my $sm = { factory => { %{ dnn('ETHERNET', 50, 100) }, allowedMacAddresses => [$mac] }, internet => dnn('IPV4', 50, 100) };
    role(udm => udm(\$sm));
    $pcf_decision->{policyCtrlReqTriggers} = ['UE_MAC_CH'];
    my $asks = sub { my ($ue, %more) = @_;
        my $c = answer(create($ue, 5, dnn => 'factory', n1 => n1(5, 1, 0xC1, 0xFF, 0xFF, 0x95), %more));
        my $n1 = $c->{part}{n1SmMsg} // '';
        # The back-off timer in units of 2 s (TS 24.008 table 10.5.163a).
        my $timer = $n1 =~ /\x37\x01(.)$/s && ord($1) >> 5 == 3 ? 'short' : 'none';
        return ($c, answer => outcome($c), timer => $timer);
    };
    start("  pdu_session_types:\n    - dnn: factory\n      allowed: [ETHERNET]\n"
        . "  ethernet:\n    - dnn: factory\n      allowed_vlan_tags: [7]\n", with_udm());
    my ($c, @answer) = $asks->(1);
    my ($kind, $address) = ('none', 'none');
    if ($c->{status} eq '201') {
        my ($selected, undef, undef, $rest) = unpack 'x4C n/a C/a a*', $c->{part}{n1SmMsg};
        ($kind, $address) = ($selected & 7, ord $rest == 0x29 ? 'yes' : 'no');
    }
    my ($policy) = map { $_->{json} } seen('pcf', qr{/sm-policies$});
    my ($n2) = grep { defined && /\x00\x86\x00\x01/ } $c->{part}{n2SmInfo}, map { values %{ $_->{part} } } to_ue(1);
    show(@answer, type => $kind, address => $address, pcf => $policy->{pduSessionType}, pcf_address => $policy->{ipv4Address},
        gnb => $n2 && $n2 =~ /\x00\x86\x00\x01(.)/s ? sprintf('%02x', ord $1) : 'none');
    # The rules at the UPF: for each direction the filters, in hex, and what else says Ethernet.
    my ($n4) = map { $_->{ie} } got('psa', 50);
    my %pdi = map { my $p = ies($_); unpack('n', $p->{56}[0]) => ies($p->{2}[0]) } @{ $n4->{1} || [] };
    my $filters = sub { join('+', map { unpack 'H*', $_ } @{ $pdi{ $_[0] }{132} || [] }) || 'none' };
    my ($far) = map { my $f = ies($_); unpack('N', $f->{108}[0]) == 1 ? ies($f->{4}[0]) : () } @{ $n4->{3} || [] };
    show(uplink => $filters->(1), downlink => $filters->(2), session => $pdi{2}{142} ? ord $pdi{2}{142}[0] : 'none',
        from => $pdi{2}{22} && $pdi{2}{22}[0], to => $far && $far->{22} && $far->{22}[0]);
    # A MAC address that the UE begins to use, and one that it does not use any more.
    my ($s) = values %{ $u->{session} };
    my $tells = sub { my ($type, $n) = @_;
        my $since = now;
        my $macs = ie($type, "\1", pack('H*', '02000000000a'), "\0\0");
        $u->{socket}->send(pfcp(56, $s->{cp}, $next_seq++, ie(39, "\2") . ie(80, ie(81, pack 'N', 2), ie(104, pack 'N', $n),
            ie(63, "\0\x40\0"), ie(143, $macs))), 0, $u->{smf}) if $s;
        run(5, sub { seen('pcf', qr{/update$}, $since) });
        my ($r) = map { $_->{json} } seen('pcf', qr{/update$}, $since);
        return join ':', @{ $r->{repPolicyCtrlReqTriggers} || ['none'] }, $r->{ueMac} // 'none', $r->{relUeMac} // 'none';
    };
    show(used => $tells->(144, 0), gone => $tells->(145, 1));
    (undef, @answer) = $asks->(2, dnn => 'internet');
    show(dnn => 'internet', @answer);
    $u->{refuse_new} = 76;
    (undef, @answer) = $asks->(3);
    show(upf => 'another_network', @answer);
    @$u{qw(refuse_new frames)} = (0, 0);
    restart_upf($u);
    $asks->(4, dnn => 'internet', n1 => n1(5, 1, 0xC1, 0xFF, 0xFF, 0x91)); # the SMF hears of it
    run(20, sub { $u->{associated} });
    run(1);
    (undef, @answer) = $asks->(5);
    show(upf => 'no_frames', @answer);
}

# Framed routes in the subscription, at a UPF that takes them and at the PCF.
sub case_framed_routes {
    my $u = $upf{psa};
    $u->{features} = "\x10\x20\0\0\0\0";
    my ($net, $other) = ('203.0.113.0/24', '198.51.100.0/24');
    my $sm;
    my $subscribed = sub { $sm = { internet => { %{ dnn('IPV4', 50, 100) }, ipv4FrameRouteList => [map { +{ ipv4Mask => $_ } } @_] } } };
    role(udm => udm(\$sm));
    my $asks = sub { my ($ue, $psi) = @_; # the session, and the routes of it at the UPF and the PCF
        my $since = now;
        my $c = answer(create($ue, $psi));
        my ($n4) = sort { $b->{up} <=> $a->{up} } values %{ $u->{session} };
        my ($policy) = map { $_->{json} } seen('pcf', qr{/sm-policies$}, $since);
        my $pdr = sub { join('+', map { s/ .*//r } @{ $n4->{routes}{ $_[0] } || [] }) || 'none' };
        return ({ ue => $ue, psi => $psi, dnn => 'internet', ref => reference($c), n4 => $n4 }, answer => outcome($c),
            uplink => $pdr->(1), downlink => $pdr->(2), pcf => join('+', @{ $policy->{ipv4FrameRouteList} || [] }) || 'none');
    };
    my $ended = sub { my ($s, $since) = @_; # the UPF's session, and what the UE hears
        run(10, sub { !$s->{n4} || (!$u->{session}{ $s->{n4}{up} } && to_ue($s->{ue}, $since)) });
        my ($m) = to_ue($s->{ue}, $since);
        my $n1 = $m && n1_of($m);
        return (n1 => nas($n1), cause => $n1 ? unpack('x4C', $n1) : 'none', upf => $s->{n4} && $u->{session}{ $s->{n4}{up} } ? 'yes' : 'no');
    };
    start("  session:\n    - {subnet: 10.45.0.0/16, dnn: internet}\n    - {subnet: 10.46.0.0/16, dnn: ims}\n", with_udm());
    my $left = sub { metric("smf_framed_routes_not_applied_total{reason=\"$_[0]\"}") };
    $subscribed->($net, '10.46.7.0/24');
    my ($first, @answer) = $asks->(1, 5);
    show(@answer, of_a_pool => $left->('pool'));
    $subscribed->($net);
    (undef, @answer) = $asks->(2, 5);
    show(other_ue => 1, @answer, taken => $left->('taken'));
    my $since = now;
    (my $second, @answer) = $asks->(1, 6);
    show(second => 1, @answer);
    show(older => 1, $ended->($first, $since));
    $subscribed->($other);
    $since = now;
    my $told = sdm_changes($second);
    show(changed => $told->{status}, $ended->($second, $since));
    $u->{has_route} = 1;
    (undef, @answer) = $asks->(3, 5);
    show(refused => 1, @answer, left => $left->('refused'));
}

# The stand-ins against each other, without an SMF, for test-scenario.sh.
sub case_self_test {
    my %c;
    my $first = headers(\%c, pack 'H*', '828684418cf1e3c2e5f23a6ba0ab90f4ff'); # RFC 7541 C.4.1, C.4.2
    my $second = headers(\%c, pack 'H*', '828684be5886a8eb10649cbf');
    show(huffman => $first->{':authority'}, table => "$second->{':authority'},$second->{'cache-control'}");
    my $j = json('{"a": [1, {"b": "x\\u002dy\\"z"}], "c": true, "d": null}');
    show(json => "$j->{a}[1]{b},$j->{c}," . (defined $j->{d} ? 'set' : 'null'), text => text({ b => [1, 'x'], a => \'true' }));
    role(self => sub { my ($r) = @_; [201, { got => $r->{json}{dnn}, n1 => unpack 'H*', $r->{part}{n1SmMsg} }, 'location', 'x' x 200] });
    $SBI = $role{self}{port};
    my $a = answer(create(7, 5, dnn => 'y' x 40000), 5);
    show(status => $a->{status}, body => length $a->{json}{got}, n1 => $a->{json}{n1}, header => length $a->{headers}{location}, path => (seen('self', qr/./))[0]{path});
    my $n4 = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $upf{psa}{port}, Proto => 'udp');
    my $exchange = sub { $n4->send(pfcp(@_)); run(0.3); recv $n4, my $p, 65535, 0; return (unpack('xC', $p), ies(substr $p, unpack('C', $p) & 1 ? 16 : 8)) };
    my ($type, $ie) = $exchange->(5, undef, 1, ie(60, "\0" . inet_aton('127.0.0.1')) . ie(96, 'time'));
    show(type => $type, cause => unpack 'C', $ie->{19}[0]);
    my $rules = ie(1, ie(56, pack 'n', 1), ie(2, ie(21, "\0" x 5), ie(93, "\2", inet_aton('10.45.0.9')))) . ie(7, ie(109, pack 'N', 1), ie(25, "\0"), ie(26, pack 'H*', '000000c35000000186a0'));
    ($type, $ie) = $exchange->(50, 0, 2, ie(57, pack('CQ>', 2, 77), inet_aton('127.0.0.1')) . $rules);
    my ($n4s) = values %{ $upf{psa}{session} };
    show(type => $type, fteid => length ies($ie->{8}[0])->{21}[0], ue => $n4s->{ue}, mbr => $n4s->{qer}{1}{mbr}, cp => $n4s->{cp});
}

my $run = main->can("case_" . $case =~ tr/-/_/r) or die "no case $case\n";
unlink $arg{state} unless $case =~ /^state-volume-/; # the sessions of the case before would come back
$run->();
