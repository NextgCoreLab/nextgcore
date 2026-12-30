#!/usr/bin/perl
# The SMF, the gNB and the data network of one UPF, for verify-upf: PFCP on port 8805, GTP-U on
# 2152, and UDP servers on 5000 and 5001 that the UE's packets reach through the UPF's source
# NAT, so that what they send back is downlink traffic. Core Perl only (perl-base), so it runs
# in the stock AMF image, without a privilege.
#
#   peer.pl CASE UPF [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   me=ADDRESS         the own address (default: the one that reaches UPF)
#   pfcp=, gtpu=, metrics=PORT          of the UPF (8805, 2152, 9090)
#   ue=ADDRESS         of the UE in the case `address` (10.45.0.7)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the UPF does not answer, or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
my ($case, $upf, @rest) = @ARGV;
die "usage: $0 CASE UPF [KEY=VALUE...]\n" unless defined $upf;

# perl-base has no Time::HiRes and no recvmsg, so on Linux both are system calls.
my ($recvmsg, $clock_gettime) = @{ { 'Linux x86_64' => [47, 228], 'Linux aarch64' => [212, 113] }
    ->{ join ' ', (POSIX::uname())[0, 4] } || [] };
require Time::HiRes unless $clock_gettime;
sub now() { # seconds, as a fraction
    return Time::HiRes::time() unless $clock_gettime;
    my $t = "\0" x 16;
    syscall $clock_gettime, 0, $t;
    my ($secs, $nanos) = unpack 'qq', $t;
    return $secs + $nanos / 1e9;
}
my %arg = (pfcp => 8805, gtpu => 2152, metrics => 9090, map { split /=/, $_, 2 } @rest);
my $packed = inet_aton($upf) or stop("no address for $upf");
$upf = inet_ntoa($packed);
$arg{me} //= IO::Socket::INET->new(PeerAddr => $upf, PeerPort => 9, Proto => 'udp')->sockhost;
my $me = $arg{me};
my $n4_upf = sockaddr_in($arg{pfcp}, $packed);
my $n3_upf = sockaddr_in($arg{gtpu}, $packed);

sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=$v" } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }

sub udp {
    my ($port) = @_;
    return IO::Socket::INET->new(LocalAddr => $me, LocalPort => $port, Proto => 'udp')
        || stop("no socket on $me:$port: $@");
}
my %socket = (n4 => udp(8805), n3 => udp(2152), 5000 => udp(5000), 5001 => udp(5001));

# --- receiving, with the TOS octet where recvmsg is known (Linux), else undef -------------------
if ($recvmsg) { setsockopt $_, 0, 13, pack 'i', 1 or stop("IP_RECVTOS: $!") for values %socket }

sub receive { # -> packet, sender, TOS
    my ($s) = @_;
    if (!$recvmsg) {
        my $from = recv $s, my $p, 65535, 0;
        return defined $from && length $from ? ($p, $from, undef) : ();
    }
    my ($name, $data, $control) = ("\0" x 16, "\0" x 65535, "\0" x 64);
    my $iov = pack 'PQ', $data, length $data;
    my $message = pack 'PLx4PQPQix4', $name, 16, $iov, 1, $control, 64, 0;
    my $n = syscall $recvmsg, fileno $s, $message, 0;
    return if $n < 0;
    my ($length, $level, $type, $tos) = unpack 'QiiC', $control;
    return (substr($data, 0, $n), $name, $length && $level == 0 && $type == 1 ? $tos : undef);
}

# --- PFCP (TS 29.244) ----------------------------------------------------------------------------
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
my $NODE = ie(60, "\0", inet_aton($me));
my $started = pack 'N', now + 2208988800;
my $seq = int rand 0x700000;

sub pfcp {
    my ($type, $seid, $n, $body) = @_;
    my $rest = (defined $seid ? pack 'Q>', $seid : '') . pack('N', $n << 8) . $body;
    return pack('CCn', defined $seid ? 0x21 : 0x20, $type, length $rest) . $rest;
}

# Sends a request, three times at most, and returns the IEs of the answer.
sub request {
    my ($type, $seid, $body, $optional) = @_;
    my ($n, $answer) = (++$seq);
    for (1 .. 3) {
        $socket{n4}->send(pfcp($type, $seid, $n, $body), 0, $n4_upf);
        run(2, sub { ($answer) = grep { $_->{type} == $type + 1 && $_->{seq} == $n } seen('pfcp'); $answer });
        return $answer->{ie} if $answer;
    }
    return if $optional;
    stop("the UPF does not answer PFCP message $type");
}
sub cause { my ($r) = @_; return $r->{19} ? unpack 'C', $r->{19}[0] : 'none' }
sub accepted { my ($r, $what) = @_; stop("$what: cause " . cause($r)) if cause($r) ne '1'; return $r }

sub associate { accepted(request(5, undef, $NODE . ie(96, $started)), 'the association') }
sub release { request(9, undef, $NODE, 1) }

# --- what is seen --------------------------------------------------------------------------------
# Everything that arrives is an event: {kind, at, ...}. `run` waits SECS, or until UNTIL is true.
my (@events, %nat, %answered, %up_of); # %up_of: the UP SEID of each own SEID
my ($echo, $ignore_reports, $report_cause) = (1, 0, sub { 1 });
sub seen { my ($kind, $since) = @_; return grep { $_->{kind} eq $kind && $_->{at} >= ($since // 0) } @events }

sub on_n4 {
    my ($p) = @_;
    my ($flags, $type) = unpack 'CC', $p;
    my $at = $flags & 1 ? 12 : 4;
    my $e = { kind => 'pfcp', type => $type, seid => $flags & 1 ? unpack('x4Q>', $p) : 0,
              seq => unpack("x${at}N", $p) >> 8, ie => ies(substr $p, $at + 4) };
    if ($type == 1) {
        $socket{n4}->send(pfcp(2, undef, $e->{seq}, ie(96, $started)), 0, $n4_upf);
        return;
    }
    if ($type == 56 || $type == 12) { # Session Report Request, Node Report Request
        $e->{kind} = $type == 56 ? 'report' : 'node';
        if ($type == 56 && $ignore_reports) { $e->{kind} = 'ignored' }
        else {
            my $again = exists $answered{"$type $e->{seq}"};
            my $cause = $answered{"$type $e->{seq}"} //= $type == 56 ? $report_cause->($e) : 1;
            my $answer = ($type == 12 ? $NODE : '') . ie(19, pack 'C', $cause);
            my $seid = $type == 56 ? $up_of{ $e->{seid} } // 0 : undef;
            $socket{n4}->send(pfcp($type + 1, $seid, $e->{seq}, $answer), 0, $n4_upf);
            return if $again;
        }
    }
    push @events, { %$e, at => now };
}

sub on_n3 {
    my ($p, $tos) = @_;
    my ($flags, $type, undef, $teid) = unpack 'CCnN', $p;
    my ($at, $next, $qfi) = (8, 0, 'none');
    if ($flags & 7) {
        $next = $flags & 4 ? unpack 'x11C', $p : 0;
        $at = 12;
        while ($next) {
            my $length = 4 * unpack "x${at}C", $p or last;
            $qfi = 63 & unpack 'x' . ($at + 2) . 'C', $p if $next == 0x85;
            $next = unpack 'x' . ($at + $length - 1) . 'C', $p;
            $at += $length;
        }
    }
    if ($type == 1) { # Echo Request
        $socket{n3}->send(pack('CCnNnCC', 0x32, 2, 6, 0, unpack('x8n', $p), 0, 0) . "\x0e\0", 0, $n3_upf) if $echo;
        push @events, { kind => 'echo', at => now };
        return;
    }
    my %e = (at => now, teid => $teid, tos => $tos, qfi => $qfi);
    if ($type == 26) { push @events, { %e, kind => 'error' } }
    elsif ($type == 31) { push @events, { %e, kind => 'headers', list => unpack 'H*', substr $p, $at } }
    elsif ($type == 254) { push @events, { %e, kind => 'marker' } }
    elsif ($type == 255) {
        my $inner = substr $p, $at;
        push @events, { %e, kind => 'gpdu', inner => $inner, text => substr($inner, 28), bytes => length $inner };
    }
}

sub on_dn {
    my ($port, $p, $from, $tos) = @_;
    my ($ue, $text) = $p =~ /^(\S+) (\S*)/ or return;
    $nat{"$ue $port"} = $from;
    push @events, { kind => 'dn', at => now, ue => $ue, text => $text, tos => $tos };
    $socket{$port}->send("pong-$text", 0, $from) if $text =~ /^ping/;
}

sub run {
    my ($secs, $until) = @_;
    my $end = now + $secs;
    while (1) {
        return 1 if $until && $until->();
        my $left = $end - now;
        return 0 if $left <= 0;
        my $bits = '';
        vec($bits, fileno $_, 1) = 1 for values %socket;
        next unless select($bits, undef, undef, $left < 0.2 ? $left : 0.2) > 0;
        for my $name (keys %socket) {
            next unless vec $bits, fileno $socket{$name}, 1;
            my ($p, $from, $tos) = receive($socket{$name}) or next;
            if ($name eq 'n4') { on_n4($p) if length $p >= 8 }
            elsif ($name eq 'n3') { on_n3($p, $tos) if length $p >= 8 }
            else { on_dn($name, $p, $from, $tos) }
        }
    }
}

# --- sessions --------------------------------------------------------------------------------------
sub fteid { return pack('CN', 1, $_[0]) . inet_aton($_[1]) }
sub header { return ie(84, pack('nN', 0x0100, $_[0]) . inet_aton($_[1])) }
sub marking { return defined $_[0] ? ie(30, pack 'CC', $_[0] << 2, 0xFC) : '' }
sub pdr { # ID PRECEDENCE PDI FAR [MORE IEs]
    my ($id, $precedence, $pdi, $far, @more) = @_;
    return ie(1, ie(56, pack 'n', $id), ie(29, pack 'N', $precedence), ie(2, $pdi), ie(108, pack 'N', $far), @more);
}
sub far { # ID ACTION PARAMETERS
    my ($id, $action, $parameters) = @_;
    return ie(3, ie(108, pack 'N', $id), ie(44, pack 'CC', $action, 0), $parameters ? ie(4, $parameters) : ());
}
sub update_far { # ID ACTION PARAMETERS, the last two only if given
    my ($id, $action, $parameters) = @_;
    return ie(10, ie(108, pack 'N', $id), defined $action ? ie(44, pack 'CC', $action, 0) : (),
        defined $parameters ? ie(11, $parameters) : ());
}
my ($DROP, $FORW, $BUFF) = (0x01, 0x02, 0x0C); # the last with NOCP
my $CHOOSE = ie(21, "\x05");
my $next_seid = 0x1000;

sub establish { # the rules -> [the answer, the own SEID]
    my ($rules) = @_;
    my $seid = ++$next_seid;
    my $r = request(50, 0, $NODE . ie(57, pack('CQ>', 2, $seid) . inet_aton($me)) . $rules);
    if (cause($r) eq '1') {
        $up_of{$seid} = unpack 'xQ>', $r->{57}[0];
    }
    return ($r, $seid);
}

# A session of one UE, as an SMF sets it up: uplink from the gNB to the data network, downlink
# to the gNB's TEID. Options: qfi, urr (its IEs), flow (a QFI for what comes from port 5001),
# marking, gnb (its address), pdr2 (more IEs for the downlink PDR's PDI).
sub rules {
    my ($s) = @_;
    my $ue = inet_aton($s->{ue});
    my $qer = sub { ie(7, ie(109, pack 'N', $_[0]), ie(25, "\0"), ie(124, pack 'C', $_[0])) };
    my $urr = $s->{urr} ? ie(81, pack 'N', 1) : '';
    my $down = ie(20, "\1") . ie(93, "\x06", $ue);
    return join '',
        pdr(1, 100, ie(20, "\0") . $CHOOSE . ie(93, "\x02", $ue), 1, ie(95, "\0"), $urr),
        pdr(2, 100, $down . ($s->{pdr2} // ''), 2, ie(109, pack 'N', $s->{qfi}), $urr),
        $s->{flow}
            ? pdr(3, 50, $down . ie(23, pack('CCn/a*', 1, 0, 'permit out 17 from any 5001 to assigned')),
                2, ie(109, pack 'N', $s->{flow}), $urr) . $qer->($s->{flow})
            : '',
        far(1, $FORW, ie(42, "\1")),
        far(2, $FORW, ie(42, "\0") . header($s->{gnb_teid}, $s->{gnb}) . marking($s->{marking})),
        $qer->($s->{qfi}),
        $s->{urr} ? ie(6, ie(81, pack 'N', 1), $s->{urr}) : '';
}
sub created { # PDR -> its TEID and address
    my ($r, $id) = @_;
    for (map { ies($_) } @{ $r->{8} || [] }) {
        next unless unpack('n', $_->{56}[0]) == $id && $_->{21};
        my ($teid, $address) = unpack 'xNa4', $_->{21}[0];
        return ($teid, inet_ntoa($address));
    }
    stop("no F-TEID for PDR $id");
}
sub session {
    my %s = (gnb_teid => 0x101, gnb => $me, qfi => 9, @_);
    my ($r, $seid) = establish(rules(\%s));
    accepted($r, 'the session');
    @s{qw(teid address)} = created($r, 1);
    @s{qw(seid up)} = ($seid, $up_of{$seid});
    return \%s;
}
sub modify { my ($s, @rules) = @_; return request(52, $s->{up}, join '', @rules) }
sub change { return accepted(modify(@_), 'the modification') }

# --- traffic ----------------------------------------------------------------------------------------
my $count = 0;
sub gpdu { my ($teid, $inner, $qfi) = @_; # an uplink PDU Session Container if there is a QFI
    my $head = defined $qfi ? pack 'nCCCCCC', 0, 0, 0x85, 1, 0x10, $qfi, 0 : '';
    return pack('CCnN', defined $qfi ? 0x34 : 0x30, 255, length($head) + length $inner, $teid) . $head . $inner;
}
sub inner { # UE PORT TEXT TOS TO: an IPv4 UDP packet from the UE to the data network
    my ($ue, $port, $text, $tos, $to) = @_;
    my $udp = pack('nnnn', 4000 + $port % 1000, $port, 8 + length $text, 0) . $text;
    my $ip = pack('CCnnnCCn', 0x45, $tos // 0, 20 + length $udp, 1, 0, 64, 17, 0) . inet_aton($ue) . inet_aton($to // $me);
    my $sum = unpack '%32n*', $ip;
    $sum = ($sum & 0xFFFF) + ($sum >> 16) for 1, 2;
    substr($ip, 10, 2) = pack 'n', ~$sum & 0xFFFF;
    return $ip . $udp;
}
sub up { my ($s, $text, $port, $tos) = @_;
    $socket{n3}->send(gpdu($s->{teid}, inner($s->{ue}, $port // 5000, "$s->{ue} $text", $tos), $s->{qfi}), 0, $n3_upf);
}
# Downlink to a UE whose uplink has been seen on this port. -> the text
sub down { my ($s, $port, $size) = @_;
    $port //= 5000;
    my $text = 'down-' . ++$count;
    $text .= '.' x ($size - length $text) if $size;
    $socket{$port}->send($text, 0, $nat{"$s->{ue} $port"} // stop("no uplink of $s->{ue} seen on port $port"));
    return $text;
}
# One packet each way: 1 if the answer of the data network is at the gNB within SECS.
sub ping { my ($s, $secs, $port) = @_;
    my $text = 'ping-' . ++$count;
    up($s, $text, $port);
    return run($secs // 3, sub { grep { $_->{text} eq "pong-$text" } seen('gpdu') }) ? 1 : 0;
}
# For the first packets after a change of the rules, which may be lost while NAT is set up.
sub reach { my ($s, $port) = @_; for (1 .. 5) { return 'yes' if ping($s, 2, $port) } return 'no' }
sub got { my ($text, $secs) = @_;
    return run($secs // 3, sub { grep { $_->{text} eq $text } seen('gpdu') }) ? 'yes' : 'no';
}

# The value of a series on /metrics, or none.
sub metric { my ($series) = @_;
    my $s = IO::Socket::INET->new(PeerAddr => $upf, PeerPort => $arg{metrics}, Timeout => 3) or return 'none';
    print $s "GET /metrics HTTP/1.0\r\nHost: upf\r\n\r\n";
    local $/;
    my $text = <$s> // '';
    return $text =~ /^\Q$series\E (\S+)$/m ? $1 : 'none';
}
sub dropped { return metric(qq(upf_dataplane_dropped_packets_by_reason_total{reason="$_[0]"})) }
sub grown { my ($before, $after) = @_; return "$before$after" =~ /none/ ? 'none' : $after - $before }
# The bits of a Report Type IE: 1 downlink data, 2 usage, 4 Error Indication.
sub reports { my ($bit, $since) = @_; return grep { $bit & unpack 'C', $_->{ie}{39}[0] } seen('report', $since) }

# --- the cases ---------------------------------------------------------------------------------------
sub case_fteid { # a session only: which address do its F-TEIDs carry?
    associate();
    show(fteid => session(ue => '10.45.0.7')->{address});
}

sub case_address {
    associate();
    my $s = session(ue => $arg{ue} // '10.45.0.7');
    show(fteid => $s->{address}, upf => $upf, ping => reach($s));
}

# An Update FAR with the Apply Action alone, BUFF and later FORW, keeps the gNB's tunnel.
sub case_idle_wake {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    change($s, update_far(2, $BUFF));
    my $since = now;
    my $text = down($s);
    run(3);
    my ($reports, $idle) = (scalar reports(1, $since), scalar seen('gpdu', $since));
    change($s, update_far(2, $FORW));
    my $woken = got($text);
    my ($first) = grep { $_->{text} eq $text } seen('gpdu');
    show(ping => $ping, reports => $reports, idle => $idle, woken => $woken,
        teid => $first ? sprintf('%x', $first->{teid}) : 'none', after => got(down($s)));
}

# Two gNBs with the same TEID, one of them only an address: what does an Error Indication end?
sub case_error_indication {
    associate();
    my $a = session(ue => '10.45.0.7');
    my $b = session(ue => '10.45.0.8', gnb => '192.0.2.2');
    my $indication = sub { # of the TEID 0x101, for a tunnel of ADDRESS
        $socket{n3}->send(pack('CCnNnCC', 0x32, 26, 16, 0, 0, 0, 0) . pack('CNCna4', 16, 0x101, 133, 4, inet_aton($_[0])), 0, $n3_upf);
        run(3);
    };
    my $before = dropped('unmatched_error_indication');
    my $since = now;
    $indication->('192.0.2.2');
    my $foreign = reports(4, $since);
    my $unmatched = grown($before, dropped('unmatched_error_indication'));
    $since = now;
    $indication->($me);
    my @own = reports(4, $since);
    show(foreign => $foreign, unmatched => $unmatched, own => scalar @own,
        session => @own ? $own[0]{seid} == $a->{seid} ? 'a' : $own[0]{seid} == $b->{seid} ? 'b' : 'other' : 'none');
}

sub case_flood { # 1000 G-PDUs for a TEID that is nobody's
    my $before = dropped('unknown_teid');
    for my $i (1 .. 1000) {
        $socket{n3}->send(gpdu(0x7FFF0001, inner('10.45.0.7', 5000, 'x'), 9), 0, $n3_upf);
        run(0.02) if $i % 20 == 0;
    }
    run(2);
    show(sent => 1000, dropped => grown($before, dropped('unknown_teid')));
}

# The UPF as an I-UPF between the gNB and a PSA, both played here.
sub i_upf {
    my ($marking) = @_;
    my ($r, $seid) = establish(pdr(1, 100, ie(20, "\0") . $CHOOSE, 1, ie(95, "\0"))
        . pdr(2, 100, ie(20, "\1") . $CHOOSE, 2, ie(95, "\0"))
        . far(1, $FORW, ie(42, "\1") . header(0x301, $me) . marking($marking))
        . far(2, $FORW, ie(42, "\0") . header(0x201, $me) . marking($marking)));
    accepted($r, 'the session of the I-UPF');
    return { seid => $seid, up => $up_of{$seid}, n3 => (created($r, 1))[0], n9 => (created($r, 2))[0] };
}
# The G-PDUs (G) and End Markers (E) that came on a TEID, in their order.
sub order { my ($teid, $since) = @_;
    return join '', map { $_->{kind} eq 'marker' ? 'E' : 'G' }
        grep { $_->{at} >= $since && ($_->{teid} // -1) == $teid && $_->{kind} =~ /^(gpdu|marker)$/ } @events;
}
sub marker { return pack 'CCnN', 0x30, 254, 0, $_[0] }

sub case_end_marker {
    associate();
    my $s = i_upf();
    my $since = now;
    my $packet = inner('10.45.0.9', 5000, 'x');
    $socket{n3}->send($_, 0, $n3_upf) for (gpdu($s->{n9}, $packet)) x 3, marker($s->{n9});
    run(2);
    $socket{n3}->send($_, 0, $n3_upf) for gpdu($s->{n3}, $packet), marker($s->{n3});
    run(2);
    my ($gnb, $psa) = (order(0x201, $since), order(0x301, $since));
    $since = now;
    $socket{n3}->send(marker(0x7FFF0001), 0, $n3_upf);
    run(2);
    show(gnb => $gnb || 'none', psa => $psa || 'none',
        unknown => scalar(grep { $_->{kind} =~ /^(marker|error|gpdu)$/ } grep { $_->{at} >= $since } @events));
}

# A path switch: SNDEM in the Update Forwarding Parameters asks for an End Marker on the old
# tunnel. A wake-up at another gNB asks for none.
sub case_path_switch {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    my $since = now;
    down($s) for 1 .. 3;
    run(1);
    change($s, update_far(2, undef, header(0x102, $me) . ie(49, "\x02")));
    down($s) for 1 .. 3;
    run(2);
    my ($old, $new) = (order(0x101, $since), order(0x102, $since));
    change($s, update_far(2, $BUFF));
    change($s, update_far(2, $FORW, header(0x103, $me)));
    $since = now;
    down($s) for 1 .. 3;
    run(2);
    show(ping => $ping, old => $old || 'none', new => $new || 'none', third => order(0x103, $since) || 'none',
        markers => scalar seen('marker'));
}

# The DSCP of what comes on N3, on N9 and at the data network.
sub case_dscp {
    associate();
    my $dscp = sub { my ($e) = @_; return $e && defined $e->{tos} ? $e->{tos} >> 2 : 'none' };
    my $s = session(ue => '10.45.0.7', marking => 8);
    my $ping = reach($s);
    my $on_n3 = sub { my $text = down($s); got($text); return grep { $_->{text} eq $text } seen('gpdu') };
    my ($first) = $on_n3->();
    change($s, update_far(2, undef, marking(10)));
    my ($second) = $on_n3->();
    up($s, 'af11', 5000, 10 << 2);
    run(3, sub { grep { $_->{text} eq 'af11' } seen('dn') });
    my ($n6) = grep { $_->{text} eq 'af11' } seen('dn');
    my $i = i_upf(18);
    $socket{n3}->send(gpdu($i->{n3}, inner('10.45.0.9', 5000, 'x'), 9), 0, $n3_upf);
    run(3, sub { grep { $_->{teid} == 0x301 } seen('gpdu') });
    my ($n9) = grep { $_->{teid} == 0x301 } seen('gpdu');
    show(ping => $ping, n3 => $dscp->($first), updated => $dscp->($second), n6 => $dscp->($n6), n9 => $dscp->($n9),
        teids => join ',', map { $_ ? sprintf '%x', $_->{teid} : 'none' } $first, $second);
}

# A host in a network behind the UE, and a server at echo=, in the UPF's pod: its answers come
# back only by the kernel's route to the TUN device.
sub case_framed_routes {
    associate();
    my $route = ie(153, '203.0.113.0/24 0.0.0.0 1');
    my $s = session(ue => '10.45.0.7', pdr2 => $route);
    my $talk = sub { my ($from, $times) = @_;
        for (1 .. $times) {
            my $text = 'ping-' . ++$count;
            $socket{n3}->send(gpdu($s->{teid}, inner($from, 5003, $text, 0, $arg{echo}), 9), 0, $n3_upf);
            return 'yes' if run(2, sub { grep { $_->{text} eq "pong-$text" && $_->{teid} == 0x101 } seen('gpdu') });
        }
        return 'no';
    };
    my $behind = $talk->('203.0.113.7', 5);
    my $before = dropped('spoofed');
    my $other = $talk->('203.0.114.7', 1);
    my $spoofed = grown($before, dropped('spoofed'));
    my ($r) = establish(rules({ ue => '10.45.0.8', gnb_teid => 0x102, gnb => $me, qfi => 9, pdr2 => $route }));
    my @why = map { $r->{$_} ? unpack 'H*', $r->{$_}[0] : 'none' } 114, 40;
    my $routes = metric('upf_framed_routes');
    accepted(request(54, $s->{up}, ''), 'the deletion');
    show(behind => $behind, other => $other, spoofed => $spoofed, second => join(':', cause($r), @why),
        routes => $routes, missing => metric('upf_framed_routes_not_installed_total'), after => metric('upf_framed_routes'));
}

# TSC Management Information (IE 199) beside the rule of a TSC flow: for a port of the NW-TT, for the
# bridge, and for a port without its number, with a rule that must not come either.
sub case_tsc {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    my $pdr = sub { my ($id, $port, $qfi) = @_;
        return pdr($id, 50 - $id, ie(20, "\1") . ie(93, "\x06", inet_aton $s->{ue}) . ie(23, pack 'CCn/a*', 1, 0, "permit out 17 from any $port to assigned"),
            2, ie(109, pack 'N', $qfi)) . ie(7, ie(109, pack 'N', $qfi), ie(25, "\0"), ie(124, pack 'C', $qfi));
    };
    change($s, $pdr->(3, 5001, 5));
    my $flows = sub { join ',', map { my $port = $_; reach($s, $port);
            my $text = down($s, $port); got($text); map { $_->{qfi} // 'none' } grep { $_->{text} eq $text } seen('gpdu') } 5000, 5001 };
    my $before = $flows->();
    my $r = modify($s, ie(199, ie(202, "\xF1\xF2\xF3"), ie(197, pack 'N', 7)), ie(199, ie(266, "\xE1\xE2")));
    my $echoed = join(',', map { unpack 'H*', $_ } @{ $r->{200} || [] }) || 'none';
    my $bad = modify($s, ie(199, ie(202, "\xF4")), $pdr->(4, 5000, 6));
    show(ping => $ping, flows => $before, containers => cause($r), echoed => $echoed,
        without_port => join(':', cause($bad), $bad->{40} ? unpack 'n', $bad->{40}[0] : 'none'), after => $flows->());
}

# Rules with an IE the UPF does not apply: an Application ID (24), Redirect Information (38).
sub case_rule_ies {
    associate();
    my $failed = sub { my ($r) = @_; return $r->{114} ? unpack "H*", $r->{114}[0] : "none" };
    my %s = (ue => '10.45.0.7', gnb_teid => 0x101, gnb => $me, qfi => 9);
    my $before = metric('upf_pfcp_sessions');
    my ($r) = establish(rules({ %s, pdr2 => ie(24, 'app') }));
    my $sessions = grown($before, metric('upf_pfcp_sessions'));
    my $s = session(%s);
    my $ping = reach($s);
    my $change = modify($s, update_far(2, undef, ie(38, "\0\0\1a")));
    show(create => cause($r), rule => $failed->($r), sessions => $sessions, ping => $ping,
        update => cause($change), far => $failed->($change), after => reach($s));
}

# Messages with a fault: what is the sender told, and is anything of them done?
sub case_malformed_messages {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    my $sessions = metric('upf_pfcp_sessions');
    my $answer = sub { # PFCP: the type, the Cause and the Offending IE
        my ($since, $a) = (now);
        $socket{n4}->send($_[0], 0, $n4_upf);
        run(2, sub { ($a) = seen('pfcp', $since); $a });
        return $a ? join ':', $a->{type}, map { my $v = $a->{ie}{$_}; $v ? hex unpack 'H*', $v->[0] : 'none' } 19, 40 : 'none';
    };
    my $establishment = sub { # the rules, without the last CUT octets
        my ($rules, $cut) = @_;
        my $body = $NODE . ie(57, pack('CQ>', 2, ++$next_seid) . inet_aton($me)) . $rules;
        return pfcp(50, 0, ++$seq, substr $body, 0, length($body) - $cut);
    };
    my $rules = rules({ ue => '10.45.0.8', gnb_teid => 0x102, gnb => $me, qfi => 9 }); # the last one is a QER
    my $whole = $establishment->($rules, 0);
    my @told = (
        version => $answer->("\x41" . substr $whole, 1),
        header => $answer->(substr $whole, 0, length($whole) - 2),
        ie => $answer->($establishment->($rules, 2)),
        rule => $answer->($establishment->($rules . ie(1, ie(56, pack 'n', 9), ie(29, pack 'N', 1), ie(108, pack 'N', 1)), 0)),
        sessions => grown($sessions, metric('upf_pfcp_sessions')));

    # G-PDUs with one extension header: of the unknown type 0xC0, empty, and longer than the packet.
    my @before = map { dropped($_) } qw(extension_header malformed_gtpu);
    my $since = now;
    for ([0xC0, 1], [0x85, 0], [0x85, 255]) {
        my ($type, $units) = @$_;
        my $rest = pack('nCC', 0, 0, $type) . pack('CCCC', $units, 0x10, 9, 0) . inner($s->{ue}, 5000, "$s->{ue} fault");
        $socket{n3}->send(pack('CCnN', 0x34, 255, length $rest, $s->{teid}) . $rest, 0, $n3_upf);
    }
    run(2);
    my ($headers) = seen('headers', $since);
    show(ping => $ping, @told, told => $headers ? $headers->{list} : 'none',
        unknown => grown($before[0], dropped('extension_header')), malformed => grown($before[1], dropped('malformed_gtpu')),
        passed => scalar(grep { $_->{text} eq 'fault' } seen('dn', $since)), after => reach($s));
}

# Uplink PDRs that come and go on the tunnel of PDR 1, with a FAR that drops, or later forwards:
# which one takes the packet?
sub case_pdr_order {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $add = sub { # ID PRECEDENCE
        my $pdi = ie(20, "\0") . ie(21, fteid($s->{teid}, $s->{address})) . ie(93, "\x02", inet_aton $s->{ue});
        return pdr($_[0], $_[1], $pdi, 3, ie(95, "\0"));
    };
    my $remove = sub { change($s, ie(15, ie(56, pack 'n', $_[0]))) };
    my $passes = sub { ping($s) ? 'yes' : 'no' };
    my $ping = reach($s);
    change($s, $add->(4, 200), far(3, $DROP));
    my $behind = $passes->();
    change($s, $add->(5, 50));
    my $before = $passes->();
    $remove->(5);
    my $removed = $passes->();
    $remove->(1);
    my $rest = $passes->();
    change($s, update_far(3, $FORW, ie(42, "\1")));
    my $forwards = $passes->();
    my $unknown = dropped('unknown_teid');
    $remove->(4);
    my $none = $passes->();
    show(ping => $ping, behind => $behind, before => $before, removed => $removed, rest => $rest,
        forwards => $forwards, none => $none, unknown => grown($unknown, dropped('unknown_teid')));
}

sub case_zero_quota {
    associate();
    my $urr = ie(62, "\1") . ie(37, "\0\x02"); # duration, and TIMQU
    my $s = session(ue => '10.45.0.7', urr => $urr);
    my $ping = reach($s);
    my $since = now;
    change($s, ie(13, ie(81, pack 'N', 1), ie(74, pack 'N', 0)));
    run(3);
    my @reports = reports(2, $since);
    my $stopped = ping($s) ? 'no' : 'yes';
    change($s, ie(13, ie(81, pack 'N', 1), ie(74, pack 'N', 3600)));
    show(ping => $ping, stopped => $stopped, trigger => join(',', usage_triggers(@reports)) || 'none', after => reach($s));
}
# Usage Reports are IE 80 within a Session Report Request.
sub usage { return map { ies($_) } map { @{ $_->{ie}{80} || [] } } @_ }
sub usage_triggers { return map { unpack 'H*', $_->{63}[0] } usage(@_) }
# The octets of a Volume Measurement: total, uplink, downlink.
sub volume { my ($u) = @_; return $u->{66} ? unpack 'xQ>Q>Q>', $u->{66}[0] : (0, 0, 0) }

# The session of an MBS service (TS 23.247): one PDR, Access to Access, with no UE address.
sub case_n4mb {
    associate();
    my ($r) = establish(pdr(1, 100, ie(20, "\0") . $CHOOSE, 1, ie(95, "\0")) . far(1, $FORW, ie(42, "\0") . header(0x401, $me)));
    accepted($r, 'the MBS session');
    my ($teid) = created($r, 1);
    $socket{n3}->send(gpdu($teid, inner('10.45.0.9', 5000, "mbs-$_")), 0, $n3_upf) for 1 .. 3;
    run(2);
    show(sent => 3, got => scalar(grep { $_->{teid} == 0x401 } seen('gpdu')), errors => scalar seen('error'));
}

# The tunnel between the UPF and the SMF, here at the TEID 0x501, of a session with the prefix
# 2001:db8:7:1::/64: what does the UE send into it, and what the SMF to the UE?
sub case_smf_tunnel {
    associate();
    my $ip6 = sub { return Socket::inet_pton(Socket::AF_INET6(), $_[0]) };
    my $icmp = sub { # SOURCE DESTINATION TYPE
        return pack('NnCC', 0x60000000, 8, 58, 255) . $ip6->($_[0]) . $ip6->($_[1]) . pack 'Cx7', $_[2];
    };
    my $ue = ie(93, "\x01", $ip6->('2001:db8:7:1::'));
    my $access = ie(20, "\0") . ie(21, "\x0d\x07") . $ue; # one F-TEID for both, by its CHOOSE ID
    my $qer = ie(109, pack 'N', 9);
    my $rules = pdr(1, 100, $access, 1, ie(95, "\0"))
        . pdr(4, 50, $access . ie(23, pack('CCn/a*', 1, 0, 'permit out 58 from ff02::2/128 to assigned')), 4, ie(95, "\0"))
        . pdr(5, 50, ie(20, "\3") . $CHOOSE, 2, ie(95, "\0"), $qer)
        . far(1, $FORW, ie(42, "\1")) . far(2, $FORW, ie(42, "\0") . header(0x101, $me))
        . ie(7, $qer, ie(25, "\0"), ie(124, "\x09"));
    my $failed = sub { my ($r) = @_; return cause($r) . ':' . ($r->{114} ? unpack 'H*', $r->{114}[0] : 'none') };
    my ($bare) = establish($rules . far(4, $FORW, ie(42, "\3")));
    my ($r, $seid) = establish($rules . far(4, $FORW, ie(42, "\3") . header(0x501, $me)));
    accepted($r, 'the session');
    my ($uplink, $own) = map { (created($r, $_))[0] } 1, 5;
    my $add = request(52, $up_of{$seid}, pdr(6, 10, ie(20, "\4") . $CHOOSE, 2));

    my $at = sub { # PACKET: the TEIDs it comes to
        my ($teid, $packet, $since) = (@_, now);
        $socket{n3}->send(gpdu($teid, $packet, $teid == $uplink ? 9 : undef), 0, $n3_upf);
        run(2);
        return grep { $_->{inner} eq $packet } seen('gpdu', $since);
    };
    my $teids = sub { return join(',', map { sprintf '%x', $_->{teid} } @_) || 'none' };
    my $solicitation = $icmp->('fe80::7', 'ff02::2', 133);
    my $solicited = $teids->($at->($uplink, $solicitation));
    my $spoofed = dropped('spoofed');
    my $foreign = $teids->($at->($uplink, $icmp->('2001:db8:7:2::7', 'ff02::2', 133)));
    $spoofed = grown($spoofed, dropped('spoofed'));
    my @answer = $at->($own, $icmp->('fe80::1', 'fe80::7', 134));

    my ($limited, $since) = (dropped('cp_limit'), now);
    for (1 .. 100) { $socket{n3}->send(gpdu($uplink, $solicitation, 9), 0, $n3_upf); run(0.005) }
    run(2);
    my $passed = grep { $_->{teid} == 0x501 } seen('gpdu', $since);
    show(bare => $failed->($bare), interface => $failed->($add), solicitation => $solicited, foreign => $foreign, spoofed => $spoofed,
        answer => $teids->(@answer), qfi => @answer ? $answer[0]{qfi} : 'none', passed => $passed, limited => grown($limited, dropped('cp_limit')));
}

# What the SMF answers to a usage report: 64 (rejected), then 1, then 65 (no such session).
sub case_report_refused {
    associate();
    my $urr = ie(62, "\2") . ie(37, "\x02\0") . ie(31, pack 'CQ>', 1, 200); # volume, VOLTH
    my $s = session(ue => '10.45.0.7', urr => $urr);
    my @cause = (64);
    $report_cause = sub { shift @cause // 1 };
    my @before = map { metric($_) } qw(upf_pfcp_session_reports_refused_total upf_pfcp_unknown_sessions_deleted_total);
    my $since = now;
    for (1 .. 20) { ping($s, 1); run(0.5); last if reports(2, $since) >= 2 }
    my ($first, $second) = map { (volume($_))[0] } usage(reports(2, $since));
    run(13); # a session that is unknown right after its establishment is not deleted
    @cause = (65);
    $since = now;
    for (1 .. 20) { ping($s, 1); run(0.5); last if reports(2, $since) }
    run(2);
    my $after = request(52, $s->{up}, '');
    show(first => $first // 'none', second => $second // 'none', deleted => cause($after),
        refused => grown($before[0], metric('upf_pfcp_session_reports_refused_total')),
        unknown => grown($before[1], metric('upf_pfcp_unknown_sessions_deleted_total')));
}

# Two QoS flows of an idle UE, then packets that nobody asks for.
sub case_dl_buffer {
    associate();
    my $s = session(ue => '10.45.0.7', flow => 5, urr => ie(62, "\2") . ie(37, "\x02\0") . ie(31, pack 'CQ>', 1, 1 << 40));
    my @ping = (reach($s, 5000), reach($s, 5001));
    my $query = ie(77, ie(81, pack 'N', 1));
    change($s, $query, update_far(2, $BUFF));
    my $since = now;
    down($s, $_) for 5000, 5001, 5000, 5001;
    run(4);
    my @flows = sort map { my $i = ies($_->{ie}{83}[0]); my $d = $i->{45} ? $i->{45}[0] : "\0"; ord($d) & 2 ? ord(substr $d, -1) & 63 : 'none' } reports(1, $since);
    my $idle = seen('gpdu', $since);
    change($s, update_far(2, $FORW));
    run(3, sub { seen('gpdu', $since) >= 4 });
    run(1);
    my ($bytes, %flushed) = 0;
    for (seen('gpdu', $since)) { $flushed{ $_->{qfi} }++; $bytes += $_->{bytes} }
    my ($u) = map { ies($_) } @{ change($s, $query)->{78} || [] };
    show(ping => join('+', @ping), reports => join(',', @flows) || 'none', idle => $idle,
        flushed => join(',', map { "$_:$flushed{$_}" } sort keys %flushed) || 'none',
        bytes => $bytes, counted => $u ? (volume($u))[2] : 'none');

    my $gauge = 'upf_dataplane_dl_buffered_bytes';
    change($s, update_far(2, $BUFF));
    my $expired = dropped('buffer_expired');
    down($s, 5000, 1000) for 1 .. 5;
    run(2);
    my $held = metric($gauge);
    run(65);
    $since = now;
    change($s, update_far(2, $FORW));
    run(2);
    show(held => $held, later => metric($gauge), expired => grown($expired, dropped('buffer_expired')),
        late => scalar seen('gpdu', $since));
}

# The SMF hears no Session Report for 20 s, and then again. One downlink packet in all.
sub case_ddn_lost {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    change($s, update_far(2, $BUFF));
    my $since = now;
    $ignore_reports = 1;
    my $text = down($s);
    run(20);
    my $ignored = seen('ignored', $since);
    $ignore_reports = 0;
    my $again = run(30, sub { reports(1, $since) }) ? 'yes' : 'no';
    change($s, update_far(2, $FORW));
    show(ping => $ping, ignored => $ignored, again => $again, got => got($text));
}

sub case_idle_latency { # one downlink packet a second, from the data network to the gNB
    my $n = $arg{count} // 100;
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    my @ms;
    for (1 .. $n) {
        my $start = now;
        my $text = down($s);
        push @ms, 1000 * (now - $start) if got($text, 1) eq 'yes';
        run($start + 1 - now);
    }
    @ms = sort { $a <=> $b } @ms;
    show(ping => $ping, sent => $n, got => scalar @ms, @ms ? (median => sprintf('%.2f', $ms[@ms / 2]), max => sprintf '%.2f', $ms[-1]) : ());
    show(map { $_ => metric($_) } qw(upf_gtpu_socket_dropped_packets_total upf_tun_dropped_packets_total));
}

# How many packets of 64 bytes a second the UPF forwards: dir=ul or dl, ues=N, secs=10.
# SENDERS processes send as fast as they can for SECS. -> how many packets they sent
sub blast { my ($senders, $secs, $from, @packets) = @_; # [packet, address]
    my @children;
    for (1 .. $senders) {
        pipe my $told, my $tell or stop("pipe: $!");
        my $pid = fork // stop("fork: $!");
        if (!$pid) {
            my ($sent, $end) = (0, now + $secs);
            while (now < $end) {
                for (1 .. 1 + 64 / @packets) { for my $p (@packets) { $sent++ if defined send $from, $p->[0], 0, $p->[1] } }
            }
            syswrite $tell, $sent;
            POSIX::_exit(0);
        }
        push @children, [$pid, $told];
    }
    # What arrives stays unread: it would cost the CPU time that the senders need.
    delete local @socket{qw(n3 5000 5001)};
    run($secs + 1);
    my $sent = 0;
    for (@children) { sysread $_->[1], my $n, 32; $sent += $n || 0; waitpid $_->[0], 0 }
    return $sent;
}
# What the kernel dropped at the socket of a port, for nobody read it, or none (not Linux).
sub unread { my ($port) = @_;
    open my $f, '<', '/proc/net/udp' or return 'none';
    my $hex = sprintf ':%04X', $port;
    for (<$f>) { my @f = split; return $f[-1] if $f[1] =~ /$hex$/ }
    return 'none';
}
sub case_throughput {
    my ($ul, $ues, $secs) = (($arg{dir} // 'ul') eq 'ul', $arg{ues} // 1, $arg{secs} // 10);
    associate();
    my @s = map { session(ue => "10.45.0.$_", gnb_teid => 0x100 + $_) } 11 .. 10 + $ues;
    my $ping = 'yes';
    reach($_) eq 'yes' or $ping = 'no' for @s;
    show(ping => $ping);
    return if $ping eq 'no';
    my $text = '.' x 36; # and 28 octets of headers
    my ($from, $at, $port) = $ul ? ($socket{n3}, $socket{5000}, 5000) : ($socket{5000}, $socket{n3}, 2152);
    my @packets = map { $ul ? [gpdu($_->{teid}, inner($_->{ue}, 5000, $text), $_->{qfi}), $n3_upf] : [$text, $nat{"$_->{ue} 5000"}] } @s;
    my @counters = ($ul ? qw(upf_dataplane_ul_packets_total upf_gtpu_socket_dropped_packets_total)
        : qw(upf_dataplane_dl_packets_total upf_tun_dropped_packets_total), 'upf_dataplane_dropped_packets_total');
    my $measure = sub { my ($senders, $secs) = @_;
        my @before = ((map { metric($_) } @counters), dropped('queue_full'), unread($port));
        my $sent = blast($senders, $secs, $from, @packets);
        my @after = ((map { metric($_) } @counters), dropped('queue_full'), unread($port));
        my ($forwarded, $kernel, $dropped, $queue_full, $unread) = map { grown($before[$_], $after[$_]) } 0 .. 4;
        # What is left in the socket is no more than its buffer holds.
        my $left = 0;
        while (1) {
            vec(my $bits = '', fileno $at, 1) = 1;
            last unless select($bits, undef, undef, 0) > 0;
            my ($p, undef, $tos) = receive($at) or last;
            if ($ul || unpack('xC', $p) == 255) { $left++ } else { on_n3($p, $tos) if length $p >= 8 }
        }
        my %r = (senders => $senders, offered => $sent, forwarded => $forwarded, arrived => $unread eq 'none' ? 'none' : $unread + $left,
            queue_full => $queue_full, kernel => $kernel, dropped => $dropped);
        return \%r if grep { $_ eq 'none' } $forwarded, $kernel, $dropped, $queue_full;
        # Packets that neither the UPF nor its sockets have seen: lost on the way to it.
        $r{elsewhere} = $sent - $forwarded - $dropped - $kernel;
        $r{limit} = $queue_full + $kernel >= $sent / 100 ? 'upf' : $r{elsewhere} >= $sent / 100 ? 'path' : 'sender';
        return \%r;
    };
    # No more senders than it takes: they may need the CPUs of the UPF.
    my ($senders, $most) = (1, $arg{senders} // 4);
    $senders *= 2 while $senders < $most && ($measure->($senders, $arg{probe} // 1)->{limit} // '') ne 'upf';
    my $r = $measure->($senders, $secs);
    # A burst that filled a buffer in the short time need not do so in the long one.
    $r = $measure->($senders *= 2, $secs) while $senders < $most && ($r->{limit} // '') eq 'sender';
    show(map({ $_ => $r->{$_} // 'none' } qw(senders offered forwarded arrived queue_full kernel dropped elsewhere limit)),
        offered_pps => int $r->{offered} / $secs, pps => $r->{forwarded} eq 'none' ? 'none' : int $r->{forwarded} / $secs);
}

# SMF A: traffic for SECS, and what the UPF tells of its associations and sessions meanwhile.
sub case_smf_a {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    show(up => sprintf('%x', $s->{up}), ping => $ping);
    my ($end, $last, $sent, $lost) = (now + ($arg{secs} // 100), '', 0, 0);
    while (now < $end) {
        my $start = now;
        $sent++;
        $lost++ unless ping($s, 1);
        my $now = join ' ', 'associations=' . metric('upf_pfcp_associations'), 'sessions=' . metric('upf_pfcp_sessions');
        print "$now\n" if $now ne $last;
        $last = $now;
        run($start + 0.5 - now);
    }
    show(sent => $sent, lost => $lost);
}
# SMF B: a session of its own, and a deletion of A's (up=SEID). It ends without a word.
sub case_smf_b {
    associate();
    my $ping = reach(session(ue => '10.45.128.7'));
    my $name = 'upf_pfcp_unauthorized_messages_total';
    my $before = metric($name);
    my $cause = $arg{up} ? cause(request(54, hex $arg{up}, '')) : 'none';
    show(ping => $ping, deletion => $cause, unauthorized => grown($before, metric($name)));
    exit;
}

# The UPF restarts while the gNB goes on sending on the old TEID.
sub case_restart {
    my $recovery = sub { my $r = request(1, undef, ie(96, $started), 1); return $r ? unpack 'N', $r->{96}[0] : undef };
    associate();
    my $s = session(ue => '10.45.0.7');
    my ($ping, $old) = (reach($s), $recovery->());
    show(ready => 'yes', ping => $ping);
    my ($back, $end) = (undef, now + 120);
    while (!$back && now < $end) {
        my $now = $recovery->();
        $back = now if defined $now && $now != $old;
        up($s, 'old');
        run(0.5);
    }
    stop('the UPF has not restarted') unless $back;
    run(0.5), up($s, 'old') while now < $back + 90 && !seen('error');
    my ($first) = seen('error');
    associate();
    my $new = session(ue => '10.45.0.7');
    show(silent => $first ? int($first->{at} - $back) : 'none', teid => $new->{teid} == $s->{teid} ? 'same' : 'other',
        seid => $new->{up} == $s->{up} ? 'same' : 'other', after => reach($new));
}

# A gNB that has lost every tunnel at once: 200 Error Indications.
sub case_report_burst {
    associate();
    my %left = map { my $s = session(ue => '10.45.1.' . $_, gnb_teid => 0x1000 + $_); $s->{seid} => $s } 1 .. 200;
    my $since = now;
    $socket{n3}->send(pack('CCnNnCC', 0x32, 26, 16, 0, 0, 0, 0) . pack('CNCna4', 16, $_->{gnb_teid}, 133, 4, inet_aton($me)), 0, $n3_upf) for values %left;
    run(10, sub { reports(4, $since) >= 200 });
    run(2);
    my %reported;
    $reported{ $_->{seid} }++ for reports(4, $since);
    show(sessions => scalar keys %left, reported => scalar(grep { $left{$_} } keys %reported), twice => scalar(grep { $_ > 1 } values %reported),
        map { ("without_room_$_" => metric(qq(upf_dataplane_reports_without_room_total{report="$_"}))) } qw(path error_indication));
}

# The gNB answers no Echo Request, one each minute, and later it does again.
sub case_path_failure {
    associate();
    my $s = session(ue => '10.45.0.7');
    my $ping = reach($s);
    my $node = sub { my ($bit, $ie) = @_; return grep { $bit & unpack('C', $_->{ie}{101}[0]) && index($_->{ie}{$ie}[0] // '', inet_aton($me)) >= 0 } seen('node') };
    $echo = 0;
    run(290, sub { $node->(1, 102) });
    run(5);
    my $failed = $node->(1, 102);
    $echo = 1;
    run(130, sub { $node->(2, 187) });
    run(5);
    show(ping => $ping, echoes => scalar seen('echo'), failed => $failed, recovered => scalar $node->(2, 187));
}

(my $name = "case_$case") =~ tr/-/_/;
my $sub = main->can($name) or die "no case $case\n";
$sub->();
release();
