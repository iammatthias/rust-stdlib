//! Go's `transport_test.go` cases that need the transport's internals, which
//! Go reaches through `export_test.go`.
use super::*;
use crate::net::http::{client::Client, handler_func, httptest};

/// Go's `Transport.IdleConnKeysForTesting`, one entry per idle connection.
fn idle_conn_count(t: &Transport) -> usize {
    lock(&t.core().pool).idle.values().map(Vec::len).sum()
}

/// Go's `ExportCloseTransportConnsAbruptly`: closes each idle connection's
/// socket without telling the transport.
fn close_transport_conns_abruptly(t: &Transport) {
    let pool = lock(&t.core().pool);
    for pc in pool.idle.values().flatten() {
        let _ = pc.conn.close();
    }
}

fn client_for(t: &Arc<Transport>) -> Client {
    Client {
        transport: Some(t.clone()),
        ..Client::default()
    }
}

fn body_string(resp: Response) -> String {
    let body = resp.body.expect("response body");
    let b = body.read_all().expect("read body");
    body.close().expect("close body");
    String::from_utf8_lossy(&b).into_owned()
}

/// Go's `TestTransportRemovesDeadIdleConnections`.
#[test]
fn transport_removes_dead_idle_connections() {
    let ts = httptest::Server::new(handler_func(|w, r| {
        let _ = w.write_string(&r.remote_addr);
    }))
    .unwrap();
    let tr = Arc::new(Transport::default());
    let c = client_for(&tr);
    // A POST, so the transport's retry of idempotent requests stays out of it.
    let do_req = |name: &str| {
        let res = c
            .post(&ts.url, "", None)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(res.status_code, 200, "{name}");
        body_string(res);
    };
    do_req("first");
    assert_eq!(idle_conn_count(&tr), 1);

    ts.close_client_connections();

    let start = std::time::Instant::now();
    while idle_conn_count(&tr) != 0 {
        assert!(
            start.elapsed() < StdDuration::from_secs(10),
            "Transport hasn't noticed idle connection's death"
        );
        std::thread::sleep(StdDuration::from_millis(10));
    }

    do_req("second");
}

/// Go's `TestTransportServerClosingUnexpectedly`.
#[test]
fn transport_server_closing_unexpectedly() {
    let ts = httptest::Server::new(handler_func(|w, r| {
        let _ = w.write_string(&r.remote_addr);
    }))
    .unwrap();
    let tr = Arc::new(Transport::default());
    let c = client_for(&tr);
    let fetch = |n: u32, mut retries: u32| -> String {
        loop {
            let res = c.get(&ts.url).and_then(|res| {
                let body = res.body.expect("response body");
                let b = body.read_all()?;
                body.close()?;
                Ok(String::from_utf8_lossy(&b).into_owned())
            });
            match res {
                Ok(body) => return body,
                Err(_) if retries > 0 => {
                    std::thread::sleep(StdDuration::from_secs(1) / retries);
                    retries -= 1;
                }
                Err(e) => panic!("error in req #{n}, GET: {e}"),
            }
        }
    };

    let body1 = fetch(1, 0);
    let body2 = fetch(2, 0);

    close_transport_conns_abruptly(&tr);

    let body3 = fetch(3, 5);

    assert_eq!(body1, body2, "expected body1 and body2 to be equal");
    assert_ne!(body2, body3, "expected body2 and body3 to be different");
}
