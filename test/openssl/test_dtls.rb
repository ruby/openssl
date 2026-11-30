# frozen_string_literal: true
require_relative "utils"

if defined?(OpenSSL::SSL::DTLSSocket)

class OpenSSL::TestDTLS < OpenSSL::SSLTestCase
  def make_server_context
    sctx = OpenSSL::SSL::DTLSContext.new
    sctx.add_certificate(@svr_cert, @svr_key)
    sctx
  end

  # Runs the procs and the block in threads and waits for them, in the same
  # way as start_server_proc does.
  private def start_threads(*procs, &block)
    procs << block if block
    threads = procs.map do |pr|
      Thread.new do
        Thread.current.report_on_exception = false
        pr.call
        assert_clean_thread
      end
    end
  ensure
    # If a thread did 'pend', re-raise it.
    pend = nil
    threads&.each { |th|
      begin
        timeout = EnvUtil.apply_timeout_scale(30)
        th.join(timeout) or
          th.raise(RuntimeError, "[start_threads] thread did not exit in #{timeout} secs")
      rescue Test::Unit::PendedError
        pend = $!
      rescue Exception
      end
    }
    raise pend if pend
    assert_join_threads(threads) if threads
  end

  # Yields a pair of UDPSockets that are connected to each other.
  private def socketpair
    host = "127.0.0.1"
    udpc = UDPSocket.new
    udpc.bind(host, 0)
    udps = UDPSocket.new
    udps.bind(host, 0)
    udpc.connect(host, udps.local_address.ip_port)
    udps.connect(host, udpc.local_address.ip_port)

    yield udpc, udps
  ensure
    udpc&.close
    udps&.close
  end

  # Completes the handshake over a pair of underlying sockets, and yields the
  # DTLSSockets of the client and the server.
  private def dtls_pair(csock, ssock, cctx = OpenSSL::SSL::DTLSContext.new,
                        sctx = make_server_context)
    c = OpenSSL::SSL::DTLSSocket.new(csock, cctx)
    s = OpenSSL::SSL::DTLSSocket.new(ssock, sctx)
    start_threads(proc { s.accept }) { c.connect }
    start_threads { yield c, s }
  end

  def test_handshake
    cctx = OpenSSL::SSL::DTLSContext.new
    cctx.cert_store = OpenSSL::X509::Store.new.tap { |store|
      store.add_cert(@ca_cert)
    }
    cctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock, cctx) do |c, s|
        assert_same(csock, c.to_io)
        assert_match(/\ADTLSv1/, c.ssl_version)
        assert_equal(c.ssl_version, s.ssl_version)
        assert_equal(@svr_cert.to_der, c.peer_cert.to_der)

        assert_equal(3, c.syswrite("abc"))
        assert_equal("abc", s.sysread(100))
        s.syswrite("def")
        assert_equal("def", c.readpartial(100))

        # The rest of a record is kept for the next read
        c.syswrite("0123456789")
        assert_equal("0123", s.sysread(4))
        assert_equal(6, s.pending)
        assert_equal("456789", s.sysread(100))

        c.close
        assert_raise(EOFError) { s.sysread(100) }
      end
    end
  end


  private def make_io_like(sock)
    klass = Class.new
    required = %i[
      read_nonblock
      write_nonblock
      wait_readable
      wait_writable
      close
      closed?
    ]
    required.each do |name|
      klass.define_method(name) { |*args, **kwargs|
        sock.__send__(name, *args, **kwargs)
      }
    end
    klass.new
  end

  def test_io_like
    socketpair do |csock, ssock|
      cobj = make_io_like(csock)
      sobj = make_io_like(ssock)
      dtls_pair(cobj, sobj) do |c, s|
        assert_same(cobj, c.to_io)
        c.syswrite("abc")
        assert_equal("abc", s.sysread(100))
        s.syswrite("def")
        assert_equal("def", c.sysread(100))
      end
    end
  end

  def test_new
    sock = UDPSocket.new
    ssl = OpenSSL::SSL::DTLSSocket.new(sock)
    assert_instance_of(OpenSSL::SSL::DTLSContext, ssl.context)
  ensure
    sock&.close
  end

  def test_servername_cb
    sctx2 = make_server_context
    sctx = make_server_context
    sctx.servername_cb = proc { sctx2 }
    socketpair do |csock, ssock|
      c = OpenSSL::SSL::DTLSSocket.new(csock)
      c.hostname = "localhost"
      s = OpenSSL::SSL::DTLSSocket.new(ssock, sctx)
      start_threads(proc { s.accept }) { c.connect }
      assert_same(sctx2, s.context)
    end
  end

  def test_minmax_version
    # Assumption: OpenSSL supports DTLS 1.2, and it is enabled by default

    # Client supports DTLS 1.2 only
    cctx = OpenSSL::SSL::DTLSContext.new
    cctx.min_version = cctx.max_version = OpenSSL::SSL::DTLS1_2_VERSION
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock, cctx) do |c, s|
        assert_equal("DTLSv1.2", c.ssl_version)
        assert_equal("DTLSv1.2", s.ssl_version)
      end
    end

    # Server supports up to DTLS 1.2
    sctx = make_server_context
    sctx.max_version = :DTLS1_2
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock, OpenSSL::SSL::DTLSContext.new, sctx) do |c, s|
        assert_equal("DTLSv1.2", c.ssl_version)
        assert_equal("DTLSv1.2", s.ssl_version)
      end
    end
  end

  def test_minmax_version_dtls13
    # DTLS 1.3 was added in OpenSSL 4.1
    omit "DTLS 1.3 is not supported" unless openssl?(4, 1, 0)

    cctx = OpenSSL::SSL::DTLSContext.new
    begin
      cctx.min_version = :DTLS1_3
    rescue OpenSSL::SSL::SSLError
      omit "DTLS 1.3 is disabled by a compile-time option"
    end
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock, cctx) do |c, s|
        assert_equal("DTLSv1.3", c.ssl_version)
        assert_equal("DTLSv1.3", s.ssl_version)

        c.syswrite("abc")
        assert_equal("abc", s.sysread(100))
        s.syswrite("def")
        assert_equal("def", c.sysread(100))
      end
    end
  end

  def test_short_write
    socketpair do |csock, ssock|
      obj = make_io_like(csock)
      dtls_pair(obj, ssock) do |c, s|
        obj.define_singleton_method(:write_nonblock) { |str, **kwargs|
          super(str.byteslice(0, 1), **kwargs)
        }
        assert_raise_with_message(TypeError, /whole datagram/) {
          c.syswrite("abc")
        }
      end
    end
  end

  def test_event_timeout
    socketpair do |csock, ssock|
      obj = make_io_like(ssock)
      sent = 0
      obj.define_singleton_method(:write_nonblock) { |str, **kwargs|
        sent += 1
        super(str, **kwargs)
      }
      c = OpenSSL::SSL::DTLSSocket.new(csock)
      s = OpenSSL::SSL::DTLSSocket.new(obj, make_server_context)
      assert_nil(s.event_timeout)
      assert_nil(s.handle_events)

      # The server sends its first flight, which the client does not answer
      assert_equal(:wait_readable, c.connect_nonblock(exception: false))
      while sent == 0
        ssock.wait_readable
        assert_equal(:wait_readable, s.accept_nonblock(exception: false))
      end
      flight = sent
      assert_kind_of(Float, s.event_timeout)

      # It is sent again when the timer expires
      sleep(s.event_timeout) while s.event_timeout > 0
      assert_nil(s.handle_events)
      assert_operator(sent, :>, flight)
      assert_equal(:wait_readable, s.accept_nonblock(exception: false))
    end
  end

  def test_retransmission
    socketpair do |csock, ssock|
      c = OpenSSL::SSL::DTLSSocket.new(csock)
      s = OpenSSL::SSL::DTLSSocket.new(ssock, make_server_context)
      server_proc = proc do
        # The first datagram from the client is lost
        ssock.wait_readable
        ssock.recv_nonblock(65536)
        s.accept
      end
      start_threads(server_proc) { c.connect }
      start_threads do
        c.syswrite("abc")
        assert_equal("abc", s.sysread(100))
      end
    end
  end

  def test_retransmission_after_handshake
    # DTLS 1.3 was added in OpenSSL 4.1
    omit "DTLS 1.3 is not supported" unless openssl?(4, 1, 0)

    cctx = OpenSSL::SSL::DTLSContext.new
    begin
      cctx.min_version = :DTLS1_3
    rescue OpenSSL::SSL::SSLError
      omit "DTLS 1.3 is disabled by a compile-time option"
    end
    socketpair do |csock, ssock|
      obj = make_io_like(ssock)
      dtls_pair(csock, obj, cctx) do |c, s|
        # The server waits for the client to acknowledge NewSessionTicket
        # messages, which the client has not read yet. They are sent again
        # while the server is waiting in #sysread.
        assert_not_nil(s.event_timeout)
        retransmitted = Thread::Queue.new
        obj.define_singleton_method(:write_nonblock) { |str, **kwargs|
          retransmitted << true
          super(str, **kwargs)
        }
        start_threads(proc { retransmitted.pop; c.syswrite("abc") }) do
          assert_equal("abc", s.sysread(100))
        ensure
          retransmitted.close
        end
      end
    end
  end

  def test_connect_timeout
    timeout_error = defined?(IO::TimeoutError) ? IO::TimeoutError : IOError

    # The server does not answer
    socketpair do |csock, ssock|
      ssl = OpenSSL::SSL::DTLSSocket.new(csock)
      start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      start_threads do
        assert_raise(timeout_error) { ssl.connect(timeout: 1.2) }
      end
      taken = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
      # Waking up after 1 second to send the first flight again is not the
      # timeout, and does not put it off until the timer expires again
      assert_operator(taken, :>=, 1.2)
      assert_operator(taken, :<, 1.2 + EnvUtil.apply_timeout_scale(1.5))

      # The first flight has arrived twice
      sizes = []
      sizes << ssock.recv_nonblock(65536).bytesize while ssock.wait_readable(0)
      assert_not_empty(sizes)
      assert_equal(sizes[0, sizes.size / 2] * 2, sizes)
    end
  end

  def test_read_with_timeout
    timeout_error = defined?(IO::TimeoutError) ? IO::TimeoutError : IOError

    # The underlying socket is always readable, but has nothing but datagrams
    # that DTLS discards
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock) do |c, s|
        ssock.define_singleton_method(:timeout) { 0.1 }
        ssock.define_singleton_method(:wait_readable) { |*|
          csock.send("junk", 0)
          self
        }
        assert_raise(timeout_error) { s.sysread(100) }
      end
    end

    # A record that arrives after the timeout is left for the next read
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock) do |c, s|
        timeout = 0.1
        ssock.define_singleton_method(:timeout) { timeout }
        ssock.define_singleton_method(:wait_readable) { |*args|
          if timeout
            sleep(timeout + 0.05)
            c.syswrite("abc")
            nil
          else
            super(*args)
          end
        }
        assert_raise(timeout_error) { s.sysread(100) }
        timeout = nil
        assert_equal("abc", s.sysread(100))
      end
    end
  end

  def test_buffering_write
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock) do |c, s|
        # Each string is written as one record at once
        c.sync = false
        assert_equal(6, c.write("abc", "def"))
        c << "ghi"
        c.puts("jkl", "mno")
        c.print("pqr", "stu")
        c.printf("%s", "vwx")
        c.putc("y")
        assert_equal(%W[abc def ghi jkl\nmno\n pqrstu vwx y],
                     7.times.map { s.sysread(100) })
        assert_same(c, c.flush)
        assert_equal(3, c.write_nonblock("abc"))
        assert_equal("abc", s.sysread(100))

        # A record cannot hold more than 16384 bytes. What could not be
        # written is not kept for the next write.
        assert_raise_with_message(OpenSSL::SSL::SSLError, /too big/) {
          c.write("x" * 16385)
        }
        assert_equal(3, c.write("abc"))
        assert_equal("abc", s.sysread(100))
        assert_nil(c.close)
        assert_raise(EOFError) { s.sysread(100) }
      end
    end

    # Nothing is written before the handshake
    socketpair do |csock, ssock|
      ssl = OpenSSL::SSL::DTLSSocket.new(csock)
      assert_same(ssl, ssl.flush)
      assert_nil(ssl.close)
      assert_nil(ssock.wait_readable(0))
    end
  end

  def test_buffering_read
    socketpair do |csock, ssock|
      dtls_pair(csock, ssock) do |c, s|
        # Lines and reads may span records
        c.write("ab", "c\nde", "f\ngh")
        assert_equal("abc\n", s.gets)
        assert_equal("de", s.read(2))
        assert_equal("f", s.getc)
        s.ungetc("F")
        assert_equal("F\n", s.readline)
        assert_equal("gh", s.readpartial(100))
        assert_equal(:wait_readable, s.read_nonblock(100, exception: false))

        c.write("ijkl", "mnop")
        assert_equal("ijklmn", s.read(6))
        assert_equal("op", s.read_nonblock(100))

        c.puts("qr", "st")
        c.close
        assert_not_predicate(s, :eof?)
        assert_equal(["qr\n", "st\n"], s.each_line.to_a)
        assert_predicate(s, :eof?)
        assert_equal("", s.read)
        assert_nil(s.read(1))
        assert_nil(s.gets)
      end
    end
  end

end

end
