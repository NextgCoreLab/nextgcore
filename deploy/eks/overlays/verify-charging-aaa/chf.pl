#!/usr/bin/perl
# The CHF of verify-charging-aaa: Nchf_ConvergedCharging (TS 32.291) as far as the SMF uses it,
# over HTTP/2 in clear on port 8000. Core Perl only (perl-base), and curl for its own requests.
#
# /tmp/plan says what it does, in JSON. scenario.sh writes it, and it counts from then on:
#   grants  the answers for a rating group that asks for a quota, in turn: members of a
#           MultipleUnitInformation. After the last one there is no quota (QUOTA_LIMIT_REACHED).
#   notify  1: ask the SMF for a request of each open charging session (REAUTHORIZATION).
#   down    1: nothing listens on the port.
#
# It prints a line for each thing that happens. `session` is a number of its own. No line has a
# subscriber, or the URI for a notification, which has a token:
#   create|update|release session=N n=SEQUENCE triggers=A,B asks=GROUPS
#   used session=N n=SEQUENCE group=G octets=N how=ONLINE_CHARGING|OFFLINE_CHARGING why=A,B
#   again session=N n=SEQUENCE        a request that was taken before; its usage counts once
#   asked session=N status=S          its own request for a report
#   plan / down / up / refused
use strict;
use warnings;
use IO::Socket::INET;

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($PORT, $PLAN, $API) = ($ENV{VERIFY_CHF_PORT} // 8000, $ENV{CHF_PLAN} // '/tmp/plan', '/nchf-convergedcharging/v3/chargingdata');
sub show { print join(' ', @_), "\n" }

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

# --- the charging sessions --------------------------------------------------------------------
my (@session, @grants); # a session: { notify, open, n => { SEQUENCE => its answer } }
sub names { my ($list, $name) = @_; return join(',', map { ref $_ ? $_->{$name} // '?' : $_ } @{ $list || [] }) || '-' }

sub answer { # METHOD PATH BODY -> [STATUS, BODY, HEADERS...]
    my ($method, $path, $body) = @_;
    my ($id, $op) = $path =~ m{^\Q$API\E(?:/(\d+)/(update|release))?$} or return [404, {}];
    return [400, {}] unless $method eq 'POST' && ref $body eq 'HASH' && defined $body->{invocationSequenceNumber};
    if (!$op) { push @session, { open => 1, n => {} }; ($id, $op) = (scalar @session, 'create') }
    my $s = $id >= 1 ? $session[$id - 1] : undef;
    return [404, { cause => 'CHARGING_FAILED' }] unless $s;
    my $n = $body->{invocationSequenceNumber};
    if ($s->{n}{$n}) { show('again', "session=$id", "n=$n"); return $s->{n}{$n} }
    $s->{notify} = $body->{notifyUri} if $body->{notifyUri};
    $s->{open} = 0 if $op eq 'release';
    my @usage = @{ $body->{multipleUnitUsage} || [] };
    my @asks = grep { $_->{requestedUnit} } @usage;
    show($op, "session=$id", "n=$n", 'triggers=' . names($body->{triggers}, 'triggerType'), 'asks=' . names(\@asks, 'ratingGroup'));
    for my $u (@usage) {
        show('used', "session=$id", "n=$n", "group=$u->{ratingGroup}", 'octets=' . ($_->{totalVolume} // 0),
            'how=' . ($_->{quotaManagementIndicator} // '-'), 'why=' . names($_->{triggers}, 'triggerType')) for @{ $u->{usedUnitContainer} || [] };
    }
    my %answer = (invocationSequenceNumber => $n, invocationTimeStamp => $body->{invocationTimeStamp});
    $answer{multipleUnitInformation} = [map { { resultCode => 'QUOTA_LIMIT_REACHED', %{ @grants ? { resultCode => 'SUCCESS', %{ shift @grants } } : {} },
        ratingGroup => $_->{ratingGroup} } } @asks] if @asks;
    return $s->{n}{$n} = $op eq 'create' ? [201, \%answer, 'location', "$API/$id"] : $op eq 'update' ? [200, \%answer] : [204];
}

sub notify { # the URI goes to curl by a pipe, so that no list of processes has it
    my ($id) = @_;
    my $status = 'none';
    if (open my $curl, '|-', "curl -s -o /dev/null -w '%{http_code}' --max-time 5 --http2-prior-knowledge -K - >/tmp/notified") {
        print $curl join "\n", 'url = "' . $session[$id - 1]{notify} . '"', 'header = "Content-Type: application/json"',
            'data = "{\"notificationType\": \"REAUTHORIZATION\"}"', '';
        close $curl;
        if (open my $f, '<', '/tmp/notified') { $status = <$f> // 'none' }
    }
    show('asked', "session=$id", "status=$status");
}

# --- the port ---------------------------------------------------------------------------------
my ($listener, %connection);
sub hang_up { my ($c) = @_; delete $connection{ fileno $c->{socket} }; close $c->{socket} }
sub up {
    $listener = IO::Socket::INET->new(LocalPort => $PORT, ReuseAddr => 1, Listen => 64, Proto => 'tcp') or die "no listener: $!\n";
    show('up');
}
sub down {
    close $listener;
    undef $listener;
    hang_up($_) for values %connection;
    show('down');
}

sub complete {
    my ($c, $stream) = @_;
    my $s = delete $c->{stream}{$stream};
    my ($status, $body, @headers) = @{ answer($s->{headers}{':method'} // '', $s->{headers}{':path'} // '', json($s->{body})) };
    show('refused', "status=$status") if $status >= 400;
    $body = defined $body ? text($body) : '';
    push @headers, 'content-type', 'application/json' if length $body;
    syswrite $c->{socket}, message($stream, $body, ':status', $status, @headers) . frame(0, 1, $stream, '');
}

sub on_tcp {
    my ($c) = @_;
    my $n = sysread $c->{socket}, $c->{in}, 65536, length $c->{in};
    if (!$n) {
        return hang_up($c);
    }
    if (!$c->{greeted}) {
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

my $known = '';
sub look { # at the plan
    open my $f, '<', $PLAN or return;
    my $text = do { local $/; <$f> } // '';
    return if $text eq $known;
    my $plan = json($text);
    return unless ref $plan eq 'HASH'; # it is being written
    $known = $text;
    show('plan');
    @grants = @{ $plan->{grants} || [] };
    down() if $plan->{down} && $listener;
    up() if !$plan->{down} && !$listener;
    if ($plan->{notify}) { $session[$_ - 1]{open} && notify($_) for 1 .. @session }
}

up();
while (1) {
    look();
    my $r = '';
    vec($r, fileno $_, 1) = 1 for grep { defined } $listener, map { $_->{socket} } values %connection;
    next unless select $r, undef, undef, 0.2;
    if ($listener && vec $r, fileno $listener, 1) {
        my $s = $listener->accept or next;
        $connection{ fileno $s } = { socket => $s, in => '' };
    }
    for my $c (values %connection) {
        my $n = fileno $c->{socket};
        on_tcp($c) if defined $n && vec $r, $n, 1;
    }
}
