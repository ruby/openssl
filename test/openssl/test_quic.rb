# frozen_string_literal: true
require_relative "utils"

if defined?(OpenSSL::SSL)

class OpenSSL::TestQUIC < OpenSSL::TestCase
  QUIC_SUPPORTED = OpenSSL::SSL::SSLContext.respond_to?(:quic)

  def test_quic_context_client
    pend "QUIC not supported" unless QUIC_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:client)
    assert_equal :client, ctx.quic
    assert_predicate ctx, :quic?
  end

  def test_quic_context_unknown_mode_raises
    pend "QUIC not supported" unless QUIC_SUPPORTED

    assert_raise(ArgumentError) do
      OpenSSL::SSL::SSLContext.quic(:bogus)
    end
  end

  def test_tls_context_backward_compat
    ctx = OpenSSL::SSL::SSLContext.new
    assert_nil ctx.quic
    refute_predicate ctx, :quic?
  end

  def test_quic_context_frozen_after_setup
    pend "QUIC not supported" unless QUIC_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:client)
    assert_equal true, ctx.setup
    assert_predicate ctx, :frozen?
    assert_nil ctx.setup
  end

  def test_quic_context_verify_defaults
    pend "QUIC not supported" unless QUIC_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:client)
    assert_equal OpenSSL::SSL::VERIFY_NONE, ctx.verify_mode
  end

  def test_quic_socket_with_udp
    pend "QUIC not supported" unless QUIC_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:client)
    udp = UDPSocket.new
    begin
      udp.connect("127.0.0.1", 12345)
      ssl = OpenSSL::SSL::QUICSocket.new(udp, ctx)
      assert ssl, "QUICSocket should be available"
    ensure
      udp.close rescue nil
    end
  end

  def test_quic_stream_constants
    pend "QUIC not supported" unless QUIC_SUPPORTED

    assert OpenSSL::SSL::STREAM_FLAG_UNI, "STREAM_FLAG_UNI should be available"
    assert OpenSSL::SSL::STREAM_FLAG_NO_BLOCK, "STREAM_FLAG_NO_BLOCK should be available"
  end

  def test_nonblocking_accept_connection
    pend "QUIC not supported" unless QUIC_SUPPORTED

    ssock = UDPSocket.new
    ssock.bind("127.0.0.1", 0)

    csock = UDPSocket.new
    csock.connect("127.0.0.1", ssock.local_address.ip_port)

    sctx = OpenSSL::SSL::SSLContext.quic(:server)
    pkey = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new.tap do |cert|
      cert.version = 2
      cert.serial = 1
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 86400
      cert.public_key = pkey
      cert.subject = cert.issuer = OpenSSL::X509::Name.new([["CN", "localhost"]])
      cert.sign(pkey, "sha256")
    end
    sctx.add_certificate(cert, pkey)
    sctx.alpn_select_cb = -> ary { ary.last }
    ql = OpenSSL::SSL::QUICSocket.new_listener(ssock, context: sctx)

    cctx = OpenSSL::SSL::SSLContext.quic(:client)
    cctx.alpn_protocols = ["a"]
    cctx.groups = "P-256" # XXX
    cconn = OpenSSL::SSL::QUICSocket.new(csock, cctx)

    # Client sends Initial
    assert_raise(OpenSSL::SSL::SSLErrorWaitReadable) { cconn.connect_nonblock }
    # Server sends Retry
    ssock.wait_readable
    assert_raise(OpenSSL::SSL::SSLErrorWaitReadable) { ql.accept_connection_nonblock }
    # Client sends Initial
    csock.wait_readable
    assert_raise(OpenSSL::SSL::SSLErrorWaitReadable) { cconn.connect_nonblock }
    # Server sends Handshake
    ssock.wait_readable
    sconn = ql.accept_connection_nonblock
    assert_raise(OpenSSL::SSL::SSLErrorWaitReadable) { sconn.accept_nonblock }
    # Client sends 1-RTT
    csock.wait_readable
    assert_same(cconn, cconn.connect_nonblock)
    # Server sends 1-RTT
    ssock.wait_readable
    assert_same(sconn, sconn.accept_nonblock)

    # We don't use default streams on connection SSL
    assert_raise(OpenSSL::SSL::SSLError) { cconn.stream_id }
    assert_raise(OpenSSL::SSL::SSLError) { sconn.stream_id }

    cstream = cconn.new_stream
    assert_equal(0, cstream.stream_id)
    cstream.write_nonblock("abc")

    ssock.wait_readable
    sstream = sconn.accept_stream
    assert_equal(0, sstream.stream_id)
    assert_equal("abc", sstream.read_nonblock(3))
  ensure
    ssock&.close
    csock&.close
  end

  # --- Listener / server-side tests (OpenSSL 3.5+) ---

  LISTENER_SUPPORTED = QUIC_SUPPORTED &&
    OpenSSL::SSL::QUICSocket.respond_to?(:new_listener)

  def test_new_listener_creates_socket
    pend "QUIC listener not supported" unless LISTENER_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:server)
    udp = UDPSocket.new
    begin
      udp.bind("127.0.0.1", 0)
      listener = OpenSSL::SSL::QUICSocket.new_listener(udp, context: ctx)
      assert listener, "QUICSocket listener should be available"
    ensure
      udp.close rescue nil
    end
  end

  def test_accept_connection_nonblock_no_exception
    pend "QUIC listener not supported" unless LISTENER_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:server)
    udp = UDPSocket.new
    begin
      udp.bind("127.0.0.1", 0)
      listener = OpenSSL::SSL::QUICSocket.new_listener(udp, context: ctx)
      listener.listen
      result = listener.accept_connection_nonblock(exception: false)
      assert_equal :wait_readable, result
    ensure
      udp.close rescue nil
    end
  end

  def test_accept_connection_nonblock_raises
    pend "QUIC listener not supported" unless LISTENER_SUPPORTED

    ctx = OpenSSL::SSL::SSLContext.quic(:server)
    udp = UDPSocket.new
    begin
      udp.bind("127.0.0.1", 0)
      listener = OpenSSL::SSL::QUICSocket.new_listener(udp, context: ctx)
      listener.listen
      assert_raise(OpenSSL::SSL::SSLErrorWaitReadable) do
        listener.accept_connection_nonblock
      end
    ensure
      udp.close rescue nil
    end
  end
end

end
