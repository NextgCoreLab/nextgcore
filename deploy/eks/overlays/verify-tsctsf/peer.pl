#!/usr/bin/perl
# Everything around one TSCTSF, for verify-tsctsf: the NRF, the TSCTSF, and the AF with its
# subscribers, on the loopback of one pod. It starts the TSCTSF of the image itself, for each case.
# Core Perl only (perl-base), so it runs in the stock TSCTSF image, without a privilege.
#
#   peer.pl CASE [KEY=VALUE...]     CASE is the name of a sub case_* below
#
#   tsctsf=PATH        the TSCTSF (/usr/local/bin/nf-binary)
#   dir=PATH           for its configuration and log (/tmp/verify-tsctsf)
#   sbi=, metrics=PORT of the TSCTSF (7819, 9090)
#
# It tells what it saw, `key=value` pairs on lines that are printed at once, and judges nothing:
# scenario.sh does. Exit 1 if the TSCTSF does not start or refuses what it must accept.
use strict;
use warnings;
use IO::Socket::INET;
use POSIX ();

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($case, @rest) = @ARGV;
die "usage: $0 CASE [KEY=VALUE...]\n" unless defined $case;
my %arg = (tsctsf => '/usr/local/bin/nf-binary', dir => '/tmp/verify-tsctsf',
    sbi => 7819, metrics => 9090,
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

my $tsctsf; # its process ID
sub show { my @f; while (my ($k, $v) = splice @_, 0, 2) { push @f, "$k=" . ($v // 'none') } print "@f\n" }
sub stop { print "error=", join('_', split ' ', $_[0]), "\n"; exit 1 }
END { my $rc = $?; if ($tsctsf) { kill KILL => $tsctsf; waitpid $tsctsf, 0 } $? = $rc }

# --- JSON (RFC 8259), what the TSCTSF sends ----------------------------------------------------------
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
my @seen; # the requests of the TSCTSF: { role, at, method, path, json, part }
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
    return unless $connection{ fileno $c->{socket} // -1 }; # the TSCTSF has given up
    $body = defined $body ? ref $body ? text($body) : $body : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub complete { # a request of the TSCTSF, or the answer to one of ours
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
    my $type = $method eq 'PATCH' ? 'application/merge-patch+json' : 'application/json';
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

# --- the TSCTSF -----------------------------------------------------------------------------------
sub start {
    stop("something listens on port $SBI") if listening();
    mkdir $arg{dir};
    open my $f, '>', "$arg{dir}/tsctsf.yaml" or stop("$arg{dir}: $!");
    print $f "tsctsf: {}\n";
    close $f;
    unlink "$arg{dir}/tsctsf.log";
    $tsctsf = fork // stop("fork: $!");
    if (!$tsctsf) {
        delete $ENV{$_} for grep { /^(TSCTSF|PCF|NRF|NEXTGCORE|RUST|OTEL)/ } keys %ENV;
        %ENV = (%ENV, NEXTGCORE_SBI_PROFILE => 'dev', RUST_LOG => 'info', OTEL_EXPORTER_OTLP_ENDPOINT => 'http://127.0.0.1:1',
            TSCTSF_METRICS_PORT => $METRICS, NEXTGCORE_METRICS_BIND => '127.0.0.1', TSCTSF_ACTUATION => 1, PCF_URI => at('pcf'));
        open STDOUT, '>>', "$arg{dir}/tsctsf.log";
        open STDERR, '>&', \*STDOUT;
        exec { $arg{tsctsf} } $arg{tsctsf}, '-c', "$arg{dir}/tsctsf.yaml", '--sbi-port', $SBI, '--nrf-uri', at('nrf') or POSIX::_exit(127);
    }
    run(30, sub { waitpid($tsctsf, POSIX::WNOHANG()) == 0 or stop('the TSCTSF ended'); seen('nrf', qr{/nf-instances/}) && listening() })
        || stop('the TSCTSF did not start');
}
sub listening { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $SBI) or return 0; return 1 }

# --- the NFs around it ----------------------------------------------------------------------------
role(nrf => sub { my ($r) = @_; return $r->{method} eq 'PUT' ? [201, $r->{json}] : [204] });

my ($pcf, $sessions) = (204, 0); # its answer to all but a create; the app sessions it made
role(pcf => sub { my ($r) = @_;
    return [201, $r->{json}, 'location', "$r->{path}/asc-" . ++$sessions] if $r->{path} =~ m{/app-sessions$};
    return $pcf == 204 ? [204] : [$pcf, { status => $pcf, cause => 'REQUESTED_SERVICE_NOT_AUTHORIZED' }];
});
role(af => sub { return [204] });
role("silent$_" => sub { return }) for 1 .. 3;

my $told = 0; # how many requests to the PCF were printed
sub to_pcf { # the new requests to the PCF: METHOD:the end of the path
    run($_[0] // 0.3);
    my @all = seen('pcf', qr/./);
    my @new = @all[$told .. $#all];
    $told = @all;
    return join(',', map { "$_->{method}:" . ($_->{path} =~ m{app-sessions(?:/(.+))?$} ? $1 // 'new' : 'other') } @new) || 'none';
}

# --- the AF ---------------------------------------------------------------------------------------
my ($TIME, $ASTI, $QOS) = ('/ntsctsf-time-synchronization/v1', '/ntsctsf-asti/v1/configurations', '/ntsctsf-qos-tsctsf/v1');
my %QOS = (afId => 'af-1', ueIpv4 => '10.45.0.7', qosReference => 'qos-1', periodicity => 500,
    flowDescriptions => ['permit out ip from 192.0.2.1 to 10.45.0.7', 'permit in ip from 10.45.0.7 to 192.0.2.1']);
sub creates { # PATH BODY: where the resource is
    my ($path, $body) = @_;
    my $r = ask('POST', $path, $body);
    stop("not created: $r->{status}") unless $r->{status} eq '201';
    return $r->{headers}{location};
}
sub member { my ($at, $name) = @_; my $v = ask('GET', $at)->{json}{$name}; return ref $v ? scalar @$v : length($v // '') ? $v : 'empty' }
sub update { return ask('PATCH', @_)->{status} }

# --- the cases ------------------------------------------------------------------------------------
sub case_refused {
    start();
    my $at = creates("$TIME/configuration", { notificationTargetAddr => at('af') . '/notify', upNodeId => 'upf-1', timeDomain => 24 });
    show(no_target => update($at, { notificationTargetAddr => '' }), then => member($at, 'notificationTargetAddr') =~ /^http/ ? 'kept' : 'gone');
    show(domain => update($at, { timeDomain => 65560 + 256 }), then => member($at, 'timeDomain'));
    $at = creates($ASTI, { afId => 'af-1', supi => 'imsi-001010000003123', uuErrorBudget => 900 });
    show(budget => update($at, { uuErrorBudget => \'4294967303' }), then => member($at, 'uuErrorBudget'));
    $at = creates("$QOS/tsc-qos-requests", { %QOS, notificationTargetAddr => at('af') . '/notify' });
    show(no_flows => update($at, { flowDescriptions => [] }), then => member($at, 'flowDescriptions'));
    show(periodicity => update($at, { periodicity => \'4294967303' }), then => member($at, 'periodicity'));
}

sub media { my ($r) = (seen('pcf', qr/./))[-1]; return $r ? $r->{json}{ascReqData}{medComponents}{0} : {} }
sub case_updates {
    start();
    my $at = creates("$QOS/tsc-qos-requests", { %QOS, notificationTargetAddr => at('af') . '/notify' });
    show(create => to_pcf(), flows => join(',', map { $_->{fDescs}[0] =~ s/ /_/gr } map { media()->{medSubComps}{$_} // () } 1, 2) || 'none');
    show(update => update($at, { qosReference => 'qos-2', flowDescriptions => ['permit out ip from 192.0.2.9 to 10.45.0.7'] }),
        pcf => to_pcf(), qos => media()->{qosReference},
        second_flow => exists media()->{medSubComps}{2} ? defined media()->{medSubComps}{2} ? 'there' : 'removed' : 'not_said');
    $pcf = 403;
    my $r = ask('PATCH', $at, { qosReference => 'qos-3' });
    show(refused => $r->{status}, cause => $r->{json}{cause}, pcf => to_pcf(), then => member($at, 'qosReference'));
    $pcf = 404;
    show(unknown => update($at, { qosReference => 'qos-4' }), pcf => to_pcf(), then => member($at, 'qosReference'));
}

sub case_ue_moves {
    start();
    my %c = (notificationTargetAddr => at('af') . '/notify', upNodeId => 'upf-1', ueMac => '00-11-22-33-44-55');
    my $at = creates("$TIME/configuration", \%c);
    show(create => to_pcf());
    show(grandmaster => update($at, { gmEnable => \'true' }), pcf => to_pcf());
    show(moves => ask('PUT', $at, { %c, ueMac => '00-11-22-33-44-66' })->{status}, pcf => to_pcf());
    show(delete => ask('DELETE', $at)->{status}, pcf => to_pcf());
}

sub case_no_target {
    start();
    my $at = creates("$QOS/tsc-qos-requests", \%QOS);
    show(create => to_pcf());
    show(update => update($at, { qosReference => 'qos-2' }), pcf => to_pcf());
}

sub case_silent {
    start();
    my $at = creates("$QOS/tsc-qos-requests", { %QOS, notificationTargetAddr => at('af') . '/notify' });
    creates("$QOS/subscriptions", { notificationTargetAddr => at($_) . '/notify' }) for map({ "silent$_" } 1 .. 3), 'af';
    my $since = now;
    my $r = ask('PATCH', $at, { periodicity => 1000 });
    # One subscriber that does not answer took 3 s.
    show(update => $r->{status}, answer => now() - $since < 2 ? 'at_once' : 'late');
    show(told => run(12, sub { seen('af', qr{^/notify}) }) ? (seen('af', qr{^/notify}))[0]{json}{tscQosSession}{periodicity} : 'none',
        in_time => now() - $since < 2 ? 'yes' : 'no');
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
