#!/usr/bin/perl
# Everything around the NSACF, for verify-nsacf: NRF, AMFs, SMF and NWDAF, on the loopback of
# one pod. It starts the NSACF of the image itself, for each case; three of them for a slice that
# they share. Core Perl only (perl-base), so it runs in the stock NSACF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   nsacf=PATH         the NSACF (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration, state and log (/tmp/verify-nsacf)
#   sbi=PORT           of the NSACF (7813); those that share a slice have the next three
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the NSACF does not start.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (nsacf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-nsacf',
    sbi => 7813,
    map { split /=/, $_, 2 } @rest);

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

my %nsacf; # the process ID of each that runs
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; for (values %nsacf) { kill KILL => $_; waitpid $_, 0 } $? = $rc }

# --- JSON (RFC 8259), what the NSACF sends ----------------------------------------------------------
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
    return '{' . join(',', map { "\"$_\":" . text($v->{$_}) } sort keys %$v) . '}' if ref $v eq 'HASH';
    return '[' . join(',', map { text($_) } @$v) . ']' if ref $v eq 'ARRAY';
    return $$v if ref $v;
    return $v =~ /^(?:0|-?[1-9]\d{0,8})$/ ? $v : "\"$v\"";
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

my (%listener, %connection); # by file number
my %role; # NAME => { port, answer => sub (REQUEST) -> [STATUS, BODY, HEADERS...] or undef, no answer }
my @seen; # the requests of the NSACF: { role, at, method, path, json, part }
sub seen { my ($role, $path, $since) = @_;
    return grep { $_->{role} eq $role && $_->{at} >= ($since // 0) && $_->{path} =~ $path } @seen;
}

sub role {
    my ($name, $answer) = @_;
    if (!$role{$name}) {
        my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Listen => 256, Proto => 'tcp') || stop("no listener: $!");
        $role{$name} = { name => $name, port => $s->sockport, socket => $s };
        $listener{ fileno $s } = $role{$name};
    }
    $role{$name}{answer} = $answer;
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
    return unless $connection{ fileno $c->{socket} // -1 }; # the NSACF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the NSACF, or the answer to one of ours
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

our $SBI = $arg{sbi}; # where calls go
sub call { # METHOD PATH BODY PARTS -> the call; `answer` waits for it
    my ($method, $path, $body, %part) = @_;
    $path = $1 if $path =~ m{^http://[^/]+(/.*)};
    my $type = $method eq 'PATCH' ? 'application/json-patch+json' : 'application/json';
    $body = defined $body ? text($body) : '';
    if (%part) {
        $type = 'multipart/related; boundary=verify';
        $body = join "\r\n", '--verify', 'Content-Type: application/json', '', $body,
            (map { ('--verify', 'Content-Type: application/vnd.3gpp.5gnas', "Content-Id: $_", '', $part{$_}) } sort keys %part),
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

# --- the loop -------------------------------------------------------------------------------------
sub run { # SECS UNTIL: wait SECS, or until UNTIL is true
    my ($secs, $until) = @_;
    my $end = now + $secs;
    while (1) {
        return 1 if $until && $until->();
        my $left = $end - now;
        return 0 if $left <= 0;
        my $bits = '';
        vec($bits, $_, 1) = 1 for keys %listener, keys %connection;
        next unless select($bits, undef, undef, $left < 0.1 ? $left : 0.1) > 0;
        for my $fd (keys %connection) { on_tcp($connection{$fd}) if $connection{$fd} && vec $bits, $fd, 1 }
        for my $fd (keys %listener) {
            next unless vec $bits, $fd, 1;
            my $s = $listener{$fd}{socket}->accept or next;
            $connection{ fileno $s } = { socket => $s, in => '', role => $listener{$fd} };
        }
    }
}

# --- the NSACF ------------------------------------------------------------------------------------
# The three that share a slice (#3008), in place of the one: the primary, and one for each area.
my %NODE = (
    primary => { port => $arg{sbi} + 1, id => 'aaaaaaaa-3008-4000-8000-0000000000f0' },
    north => { port => $arg{sbi} + 2, id => 'aaaaaaaa-3008-4000-8000-00000000000a', areas => '[north]' },
    south => { port => $arg{sbi} + 3, id => 'aaaaaaaa-3008-4000-8000-00000000000b', areas => '[south]' },
);
our $NODE = ''; # the one that is meant
sub at_node { my ($name, $do) = @_; local ($NODE, $SBI) = ($name, $NODE{$name}{port}); return $do->() }
sub start { # the YAML of nsacf.slice_quotas, one quota a line
    my (@quotas) = @_;
    stop("something listens on port $SBI") if listening();
    mkdir $arg{dir};
    my ($id, $areas) = @{ $NODE{$NODE} || {} }{qw(id areas)};
    my $files = $arg{dir} . ($NODE && "/$NODE");
    mkdir $files;
    open my $f, '>', "$files/nsacf.yaml" or stop("$files: $!");
    print $f "nsacf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: $SBI\n  nrf:\n    uri: ", at('nrf'),
        "\n", $areas ? "  nsac_service_areas: $areas\n" : '', "  slice_quotas:\n", map { "    - {$_}\n" } @quotas;
    close $f;
    my $pid = $nsacf{$NODE} = fork // stop("fork: $!");
    if (!$pid) {
        %nsacf = ();
        delete $ENV{$_} for grep { /^(NSACF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        %ENV = (%ENV, NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
            $id ? (NEXTGCORE_NSACF_INSTANCE_ID => $id) : ());
        open STDOUT, '>>', "$arg{dir}/nsacf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{nsacf} } $arg{nsacf}, '-c', "$files/nsacf.yaml", '--state-file', "$files/state.json" or POSIX::_exit(127);
    }
    my $since = now;
    run(30, sub { waitpid($pid, POSIX::WNOHANG()) == 0 or stop('the NSACF ended'); seen('nrf', qr{/nf-instances/}, $since) && listening() })
        || stop('the NSACF did not start');
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }
sub forget { mkdir $arg{dir}; unlink "$arg{dir}/$_" for 'nsacf.log', map { $_ . 'state.json' } '', map { "$_/" } keys %NODE }
sub begin { forget(); start(@_) }
sub halt { my $pid = delete $nsacf{$NODE}; kill TERM => $pid; waitpid $pid, 0 }
sub again { run(1); halt(); start(@_) } # with the state file
sub begin_shared { # the quota of the primary NSACF
    my ($quota) = @_;
    forget();
    at_node(primary => sub { start("sst: 1, role: primary, $quota") });
    for my $area (qw(north south)) { at_node($area => sub { start('sst: 1, role: distributed') }) }
}

# --- the NFs around it ----------------------------------------------------------------------------
my %profile; # by NF instance ID, as registered
role(nrf => sub { my ($r) = @_;
    my ($id) = $r->{path} =~ m{/nf-instances/([^/?]+)};
    if ($r->{method} eq 'PUT') { $profile{$id} = $r->{json}; return [201, $r->{json}] }
    if ($r->{method} ne 'GET') { delete $profile{$id} if $r->{method} eq 'DELETE'; return [204] }
    my %q = map { split /=/, $_, 2 } split /&/, $r->{path} =~ s/.*\?//r;
    my @found = grep {
        my $p = $_;
        (!$q{'target-nf-instance-id'} || $p->{nfInstanceId} eq $q{'target-nf-instance-id'})
            && (!$q{'nsac-sai'} || grep { $_ eq $q{'nsac-sai'} } @{ $p->{nsacfInfo}{nsacSaiList} || [] })
    } values %profile;
    return [200, { validityPeriod => 60, nfInstances => \@found }];
});
role($_ => sub { [204] }) for qw(amf nwdaf);
my %ACCESS = (g => '3GPP_ACCESS', n => 'NON_3GPP_ACCESS');
my %FLAG = ('+' => 'INCREASE', '-' => 'DECREASE', '=' => 'UPDATE');
sub says { my ($r, $who) = @_; # ok, or the reason
    return 'ok' if $r->{status} eq '204';
    return $r->{json}{acuFailureList}{$who}[0]{reason} // $r->{json}{cause} // $r->{status};
}
sub accesses { my ($first, $second) = map { $ACCESS{$_} } split //, $_[0]; return (anType => $first, $second ? (additionalAnType => $second) : ()) }
# An operation is FLAG and access types, `+g`, `-gn` or `=n`, for one S-NSSAI, {sst => 1} without SLICE.
# `+g!` is for a UE that had the slice in another area.
sub operation { my ($op, $slice) = @_;
    my $moves = $op =~ s/!$//;
    return (accesses(substr $op, 1), acuOperationList => [{ updateFlag => $FLAG{ substr $op, 0, 1 }, snssai => $slice // { sst => 1 }, $moves ? (ueRegInd => \'true') : () }]) }
sub ue { my ($amf, $ue, $op, $slice) = @_; my $supi = "imsi-00101000000$ue";
    return says(ask('POST', '/nnsacf-nsac/v1/slices/ues', { nfId => $amf, eacNotificationUri => at('amf') . "/eac/$amf",
        ueACRequestInfo => [{ supi => $supi, operation($op, $slice) }] }), $supi) }
my $smf = 'smf'; # that sends for a PDU session
sub pdu { my ($session, $op, $slice) = @_; my $supi = 'imsi-001010000002997';
    my $r = ask('POST', '/nnsacf-nsac/v1/slices/pdus', { nfId => $smf, pduACRequestInfo => [{ supi => $supi, pduSessionId => $session, operation($op, $slice) }] });
    return says($r, $supi) }
sub limit { return ask('POST', '/nnsacf-nsac/v1/slices/local-configs/update', { snssai => { sst => 1 }, @_ })->{status} }
sub modes { my ($since) = @_; return join(',', map { $_->{json}{eacModeList}{1} // 'none' } seen('amf', qr{^/eac/a$}, $since)) || 'none' }

# --- the cases ------------------------------------------------------------------------------------
sub case_amf_change {
    begin('sst: 1, max_ues: 1');
    show(a => ue('a', 2995, '+g'), b => ue('b', 2995, '+g'), a_leaves => ue('a', 2995, '-g'));
    show(other_ue => ue('a', 2996, '+g'), b_leaves => ue('b', 2995, '-g'), then => ue('a', 2996, '+g'));
}

sub case_restart {
    my @quotas = ('sst: 1, max_ues: 9', 'sst: 1, sd: "00000a", max_ues: 1, max_pdu_sessions: 1');
    my $slice = { sst => 1, sd => \'"00000a"' };
    begin(@quotas);
    show(ue => ue('a', 2996, '+g', $slice), session => pdu(1, '+g', $slice));
    for (1, 2) {
        again(@quotas);
        show(ue => ue('a', 2997, '+g', $slice), session => pdu(2, '+g', $slice), whole_sst => ue('a', 2997, '+g'));
    }
    show(leaves => ue('a', 2996, '-g', $slice), then => ue('a', 2997, '+g', $slice));
}

sub case_two_legs {
    begin('sst: 1, max_pdu_sessions: 1');
    show(both => pdu(1, '+gn'), wifi_ends => pdu(1, '-n'), other => pdu(2, '+g'), last_ends => pdu(1, '-g'), then => pdu(2, '+g'));
}

sub case_move {
    begin('sst: 1, max_ues: 9');
    show(limit => limit(maxPdu3gpp => 1), first => pdu(1, '+g'), second => pdu(2, '+n'));
    show(to_full => pdu(2, '=g'), away => pdu(1, '=n'), then => pdu(2, '=g'));
}

sub case_one_access {
    begin('sst: 1, max_ues: 1, max_pdu_sessions: 1, access_types: [3GPP_ACCESS]', 'sst: 2, max_ues: 9, max_ues_n3gpp: 0');
    show(first => ue('a', 3004, '+g'), full => ue('a', 3005, '+g'), wifi => ue('a', 3005, '+n'), wifi_ends => ue('a', 3005, '-n'),
        still_full => ue('a', 3006, '+g'));
    show(session => pdu(1, '+g'), session_full => pdu(2, '+g'), session_wifi => pdu(2, '+n'));
    show(per_access => ue('a', 3004, '+n', { sst => 2 }), other => ue('a', 3004, '+g', { sst => 2 }));
}

sub case_new_limit {
    begin('sst: 1, max_ues: 100');
    ue('a', $_, '+g') for 3001 .. 3004;
    run(1);
    my @seen;
    for (5, 4, 100) {
        my $since = now;
        my $status = limit(maxUesNumber => $_);
        run(1);
        push @seen, "to_$_", "$status/" . modes($since);
    }
    show(at_first => (split /,/, modes(0))[0], @seen);
}

# The callback of a subscription is /NAME at the nwdaf; `max` is maxReports, `id` that of a PUT.
sub subscribe { my ($name, $event, %o) = @_;
    my $doc = { nfId => 'nwdaf', eventNotifyUri => at('nwdaf') . "/$name", $o{max} ? (maxReports => $o{max}) : (), $o{expiry} ? (expiry => $o{expiry}) : (),
        event => { eventType => 'NUM_OF_REGD_UES', eventFilter => [{ sst => 1 }], %$event } };
    return ask($o{id} ? 'PUT' : 'POST', '/nnsacf-slice-ee/v1/subscriptions' . ($o{id} ? "/$o{id}" : ''), $doc);
}
sub ues { return $_[0]{sliceStautsInfo}{reachedNumUes}{numericValNumUes} } # of a report
sub told { my ($name) = @_; run(1); return join(',', map { ues($_->{json}{report}) } seen('nwdaf', qr{^/$name$})) || 'none' }
sub is_there { my ($r) = @_; return ask('DELETE', "/nnsacf-slice-ee/v1/subscriptions/$r->{json}{subscriptionId}")->{status} }

sub case_threshold {
    begin('sst: 1, max_ues: 100');
    ue('a', $_, '+g') for 3001 .. 3003;
    subscribe('at', { eventTrigger => 'THRESHOLD', notifThreshold => { numericValNumUes => 3 } });
    show(at_once => told('at'));
    for (['-', 3003], ['-', 3002], ['+', 3002], ['+', 3003], ['+', 3004]) { ue('a', $_->[1], "$_->[0]g"); run(0.3) }
    show(after_2_1_2_3_4 => told('at'));
}

sub case_periodic {
    begin('sst: 1, max_ues: 100');
    ue('a', 3001, '+g');
    my %each = (eventTrigger => 'PERIODIC', notificationPeriod => 5);
    my $two = subscribe('two', \%each, max => 2);
    my $short = subscribe('short', \%each, expiry => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(now + 7)));
    run(17);
    show(two => told('two'), then => is_there($two), expired => told('short'), then => is_there($short));
}

sub case_at_once {
    begin('sst: 1, max_ues: 100');
    ue('a', 3001, '+g');
    my %now = (immediateFlag => \'true');
    my $once = subscribe('once', \%now, max => 1);
    show(answer => ues($once->{json}{report}), notified => told('once'), then => is_there($once));
    my $more = subscribe('more', \%now, max => 5);
    my $put = subscribe('more', \%now, max => 5, id => $more->{json}{subscriptionId});
    show(answer => ues($more->{json}{report}), put => ues($put->{json}{report}), left => $put->{json}{report}{eventState}{remainReports}, notified => told('more'));
}

sub case_per_access {
    begin('sst: 1, max_ues: 100');
    ue('a', 3001, '+g'); ue('a', 3002, '+g'); ue('a', 3003, '+n');
    for (qw(g n)) { subscribe($_, { accessTypeFilter => [$ACCESS{$_}], eventTrigger => 'THRESHOLD', notifThreshold => { numericValNumUes => 2 } }) }
    show(at_once_3gpp => told('g'), at_once_non_3gpp => told('n'));
    ue('a', 3004, '+n');
    show(then_3gpp => told('g'), then_non_3gpp => told('n'), type => (map { $_->{json}{report}{accessType} } seen('nwdaf', qr{^/n$}))[0]);
    my $area = subscribe('area', { serviceAreaFilter => ['a1'] });
    show(service_area => $area->{status}, cause => $area->{json}{cause});
}

sub case_smf_change {
    begin('sst: 1, max_pdu_sessions: 1');
    my $by = sub { ($smf, my $op) = @_; pdu(1, $op) };
    show(old => $by->('old', '+g'), new => $by->('new', '+g'), old_leaves => $by->('old', '-g'), other => pdu(2, '+g'));
    show(new_leaves => $by->('new', '-g'), then => pdu(2, '+g'), ends => pdu(2, '-g'));
    show(old => $by->('old', '+g'), new => $by->('new', '+g'), new_leaves => $by->('new', '-g'), then => pdu(2, '+g'));
}

sub roaming { my ($mnc, $type, @sd) = @_;
    my $r = ask('POST', '/nnsacf-nsac/v1/slices/roaming-quotas/query', { snssai => { sst => 1, @sd }, plmnId => { mcc => \'"262"', mnc => \$mnc }, quotaType => $type });
    return $r->{json}{cause} // $r->{status} if $r->{status} ne '200';
    return join '/', map { $r->{json}{$_} // 'none' } qw(maxUesNumber maxPdusNumber);
}

sub case_roaming {
    my $quota = 'sst: 1, max_ues: 1000, roaming_quotas: [{mcc: "262", mnc: "01", max_ues: 100, max_pdu_sessions: 200}, {mcc: "262", mnc: "02", max_ues: 5}]';
    my @sd = (sd => \'"00000c"');
    begin($quota);
    show(ues => roaming('"01"', 'MAX_UE_NUM'), pdus => roaming('"01"', 'MAX_PDU_NUM'), both => roaming('"01"', 'BOTH'));
    show(few => roaming('"02"', 'BOTH'), no_plmn => roaming('"03"', 'BOTH'));
    show(limit_of_an_sd => limit(snssai => { sst => 1, @sd }, maxUesNumber => 50), roaming => roaming('"01"', 'BOTH', @sd));
    again($quota);
    show(restarted => roaming('"01"', 'BOTH', @sd));
}

# The UEs, or with `pdu` the sessions, of an area: how many of these numbers are taken in.
sub taken { my ($area, $what, @numbers) = @_;
    return at_node($area => sub { scalar grep { ($what eq 'ue' ? ue('a', $_, '+g') : pdu($_, '+g')) eq 'ok' } @numbers });
}
sub in { my ($area, @ue) = @_; return at_node($area => sub { ue(@ue) }) }

sub case_shares {
    my $quota = 'max_ues: 6, max_pdu_sessions: 6, grant_step: 2, reserved_ues: 0';
    begin_shared($quota);
    show(north => taken('north', ue => 3001 .. 3005), south => taken('south', ue => 3011 .. 3013),
        sessions_north => taken('north', pdu => 1 .. 5), sessions_south => taken('south', pdu => 11 .. 13));
    run(1);
    at_node(primary => \&halt);
    my $since = now;
    my $new = in('south', 'a', 3014, '+g');
    show(alone => $new, in_time => now - $since < 2 ? 'yes' : 'no', stays => in('north', 'a', 3001, '+g'));
    at_node(primary => sub { start("sst: 1, role: primary, $quota") });
    run(6); # when nothing came back, it is asked for again after five seconds
    show(again => in('south', 'a', 3014, '+g'), north_leaves => in('north', 'a', 3001, '-g'));
    run(6);
    show(then => in('south', 'a', 3014, '+g'), and => in('south', 'a', 3015, '+g'));
}

sub case_area_change {
    my $quota = 'max_ues: 6, grant_step: 2, reserved_ues: 2';
    begin_shared($quota);
    show(north => taken('north', ue => 3001 .. 3003), south => taken('south', ue => 3011 .. 3013));
    show(moves => in('south', 'b', 3001, '+g!'), old_leaves => in('north', 'a', 3001, '-g'), new => in('south', 'b', 3014, '+g'));
    run(1);
    at_node(primary => \&halt);
    show(leaves => in('south', 'b', 3001, '-g'));
    at_node(primary => sub { start("sst: 1, role: primary, $quota") });
    run(10);
    show(then => join ',', map { in('south', 'b', $_, '+g!') } 3021 .. 3024);
}

sub case_shares_back {
    begin_shared('max_ues: 6, grant_step: 6, reserved_ues: 0');
    show(north => taken('north', ue => 3001), south => taken('south', ue => 3011 .. 3015), more => taken('south', ue => 3016));
    in('south', 'a', $_, '-g') for 3011, 3012;
    run(6);
    show(north => taken('north', ue => 3002, 3003), more => taken('north', ue => 3004));
    open my $f, '<', "$arg{dir}/nsacf.log" or stop("no log: $!");
    my %lowered = map { /NSACF aaaaaaaa-3008-4000-8000-00000000000([ab]) has \d+ of .* it did not use all of/ ? ($1 => 1) : () } <$f>;
    show(lowered => join ',', map { { a => 'north', b => 'south' }->{$_} } sort keys %lowered);
}

sub case_self_test {
    my %c;
    my $first = headers(\%c, pack 'H*', '828684418cf1e3c2e5f23a6ba0ab90f4ff'); # RFC 7541 C.4.1, C.4.2
    my $second = headers(\%c, pack 'H*', '828684be5886a8eb10649cbf');
    show(huffman => $first->{':authority'}, table => "$second->{':authority'},$second->{'cache-control'}");
    my $j = json('{"a": [1, {"b": "x\\u002dy\\"z"}], "c": true, "d": null}');
    show(json => "$j->{a}[1]{b},$j->{c}," . (defined $j->{d} ? 'set' : 'null'), text => text({ b => [1, 'x'], a => \'true', c => \'"0010"' }));
    role(self => sub { my ($r) = @_; [201, { got => $r->{json}{much}, n2 => unpack 'H*', $r->{part}{n2} }, 'location', 'x' x 200] });
    $SBI = $role{self}{port};
    my $a = answer(call('POST', '/self', { much => 'y' x 40000 }, n2 => "\0\xf1\x10"), 5);
    show(status => $a->{status}, body => length $a->{json}{got}, n2 => $a->{json}{n2}, header => length $a->{headers}{location}, path => (seen('self', qr/./))[0]{path});
}

my $run = main->can("case_" . $case =~ tr/-/_/r) or die "no case $case\n";
$run->();
