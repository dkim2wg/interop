#!/usr/bin/perl
# Writes vectors/spec-11/*.eml and vectors/spec-11.json: messages every
# verifier must judge the same way under draft-ietf-dkim-dkim2-spec-11.
# Run from the repository root: perl -Iperl/lib -Iperl/t/lib util/gen-spec11-vectors.pl
# The signatures have a fixed t=, so verify with the timestamp check off.
# A file that exists is kept (ECDSA is randomised: a rerun would change the
# P-384 signatures for no reason); --force rewrites them all.
use strict;
use warnings;
use JSON::PP;
use MIME::Base64 qw(encode_base64);
use Crypt::Digest::SHA384 qw(sha384);
use Email::MIME;
use DKIM2TestKeys;
use Mail::DKIM2;
use Mail::DKIM2::Common qw(build_signing_input);

my $EOL = "\015\012";
my $T   = 1766000000;
my $DIR = 'vectors/spec-11';
my $FORCE = grep { $_ eq '--force' } @ARGV;

sub original {
    my $plain = join($EOL, 'From: Author <a@test1.dkim2.com>', 'To: list@test2.dkim2.com',
        'Subject: a post', '', 'hello list', '');
    my $mi = Mail::DKIM2::MessageInstance->calculate(Email::MIME->new($plain));
    return "Message-Instance: " . $mi->as_string . $EOL . $plain;
}

# $message with a DKIM2-Signature by $domain over it, made without the
# Signer's own checks. $o{input} replaces the octets signed.
sub forge_sign {
    my ($message, $domain, $mf, $rt, %o) = @_;
    my ($sel, $alg) = ($o{selector} // 'sel1', $o{algorithm} // 'rsa-sha256');
    my $chain = Mail::DKIM2::Chain->from_message($message);
    my $sig = Mail::DKIM2::Signature->new(
        Sequence => ($chain->top_signature_number // 0) + 1,
        Version => $chain->top_instance, Timestamp => $T,
        Domain => $domain, MailFrom => $mf, RcptTo => [$rt],
        Signatures => [[$sel, $alg, '']]);
    my $input = $o{input} // build_signing_input(
        instances  => [ map { $chain->instance_field($_) } $chain->instance_numbers ],
        signatures => [ map { $chain->signature_field($_) } $chain->signature_numbers ],
        signing    => $sig->as_folded_string);
    my $key = DKIM2TestKeys::private_key($domain, $sel);
    my $raw = $alg eq 'nistp384-sha384'
        ? $key->sign_hash_rfc7518(sha384($input), 'SHA384')
        : $key->sign_message($input, 'SHA256', 'v1.5');
    $sig->set_tag('s', "$sel:$alg:" . encode_base64($raw, ''));
    return $sig->as_folded_string . $EOL . $message;
}

sub changed {
    my ($previous, $edit, %o) = @_;
    my $now = $edit->($previous);
    my $mi = Mail::DKIM2::MessageInstance->calculate(Email::MIME->new($now), Email::MIME->new($previous));
    $mi->set_null_body_recipe if $o{null};
    return "Message-Instance: " . $mi->as_string . $EOL . $now;
}

my $footer  = sub { $_[0] . "-- $EOL" . "list footer$EOL" };
my $subject = sub { $_[0] =~ s/^Subject: /Subject: [list] /mr };
my $from    = sub { $_[0] =~ s/^From: [^\r]*/From: Author via list <list\@test2.dkim2.com>/mr };

my @author = ('test1.dkim2.com', 'a@test1.dkim2.com', 'list@test2.dkim2.com');
my @list   = ('test2.dkim2.com', 'list@test2.dkim2.com', 'u@test3.dkim2.com');
my $signed = forge_sign(original(), @author);
my @p384   = (selector => 'nistp384', algorithm => 'nistp384-sha384');

my @cases = (
    [ 'nistp384', 'nistp384-sha384 at i=1 (section 3.4)',
      forge_sign(original(), @author, @p384) ],
    [ 'nistp384-wrong-input', 'a nistp384-sha384 signature over other octets',
      forge_sign(original(), @author, @p384, input => 'not the signing input') ],
    [ 'localpass', 'a signed Null Recipe at m=2, set by a domain the verifier accepts (section 13.1)',
      forge_sign(changed($signed, $footer, null => 1), @list), ['test2.dkim2.com'] ],
    [ 'null-recipe-unlisted', 'the same message, the verifier accepting other domains (section 14.2)',
      undef, ['test1.dkim2.com', 'lists.test2.dkim2.com', 'dkim2.com'], 'localpass' ],
    [ 'from-unchanged', 'm=2 changes the body and keeps another domain\'s From (section 11.2)',
      forge_sign(changed($signed, $footer), @list) ],
    [ 'from-changed', 'm=2 changes the body and From together',
      forge_sign(changed($signed, sub { $from->($footer->($_[0])) }), @list) ],
    [ 'from-kept-own-domain', 'm=2 changes the body, by the From domain itself',
      forge_sign(changed(forge_sign(original(), 'test1.dkim2.com', 'a@test1.dkim2.com', 'fwd@test1.dkim2.com'), $footer),
          'test1.dkim2.com', 'fwd@test1.dkim2.com', 'u@test3.dkim2.com') ],
    [ 'from-kept-headers-only', 'm=2 changes only the Subject and keeps From',
      forge_sign(changed($signed, $subject), @list) ],
    [ 'from-changed-later', 'm=2 changes the body, m=3 changes From, one signature over both',
      forge_sign(changed(changed($signed, $footer), $from), @list) ],
);

my @manifest;
for my $c (@cases) {
    my ($name, $what, $message, $accept, $same_as) = @$c;
    my $stem = $same_as // $name;
    if ($same_as || (-e "$DIR/$name.eml" && !$FORCE)) {
        open my $fh, '<:raw', "$DIR/$stem.eml" or die "$DIR/$stem.eml: $!";
        local $/;
        $message = <$fh>;
    } else {
        open my $fh, '>:raw', "$DIR/$name.eml" or die "$DIR/$name.eml: $!";
        print $fh $message;
        close $fh;
    }
    my $v = Mail::DKIM2::Verifier->new(SkipTimestampCheck => 1,
        ($accept ? (AcceptLocalPass => $accept) : ()),
        PubkeyCallback => DKIM2TestKeys::pubkey_callback())->load($message);
    push @manifest, { name => $name, file => "spec-11/$stem.eml", description => $what,
        result => $v->result,
        ($accept ? (accept_localpass => $accept) : ()),
        ($v->result eq 'pass' ? () : (detail => $v->details)) };
}
open my $fh, '>', 'vectors/spec-11.json' or die $!;
print $fh JSON::PP->new->canonical->pretty->encode({
    draft => 'draft-ietf-dkim-dkim2-spec-11',
    note  => 'Verify each file with the timestamp check off and keys from dns.json. '
           . 'accept_localpass lists the domains whose Null Recipes the verifier accepts (none when absent). '
           . 'detail is the first error string, given when result is not pass.',
    cases => \@manifest });
