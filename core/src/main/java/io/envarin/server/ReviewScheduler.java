package io.envarin.server;

import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.util.concurrent.*;

@ApplicationScoped
class ReviewScheduler {
    private static final Logger LOG=Logger.getLogger(ReviewScheduler.class);
    @Inject DataSource database;
    @ConfigProperty(name="envarin.reviews.poll-seconds", defaultValue="60") long interval;
    private ScheduledExecutorService timer;

    void start(@Observes StartupEvent event) {
        if (interval<1) throw new IllegalArgumentException("Invalid review polling interval");
        timer=Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().name("access-reviews").factory());
        timer.scheduleWithFixedDelay(this::sweep,interval,interval,TimeUnit.SECONDS);
        timer.scheduleWithFixedDelay(this::monitor,5,5,TimeUnit.SECONDS);
    }

    void stop(@Observes ShutdownEvent event) {
        if (timer!=null) timer.shutdownNow();
    }

    // One atomic statement. PostgreSQL serializes concurrent pollers per environment.
    void monitor() {
        run("SELECT trust_sweep()", "device suspensions");
        // Autocommit one locked transition per rollout. A failed stage in
        // one environment must not roll back decisions for another.
        try (var connection=database.getConnection();
             var plans=connection.prepareStatement(
                "SELECT rollout FROM fleet_current WHERE action IN ('rollout','wave','resume')");
             var tick=connection.prepareStatement("SELECT fleet_tick(?)")) {
            plans.setQueryTimeout(30);
            tick.setQueryTimeout(30);
            try (var rows=plans.executeQuery()) {
                while (rows.next()) {
                    try {
                        tick.setObject(1,rows.getObject(1));
                        tick.execute();
                    } catch (SQLException ex) {
                        LOG.error("Fleet rollout check failed, will retry",ex);
                    }
                }
            }
        } catch (SQLException | RuntimeException ex) {
            LOG.error("Fleet monitor unavailable, will retry",ex);
        }
    }

    void sweep() {
        run("SELECT review_sweep(NULL)", "access review events");
        run("SELECT recovery_sweep(NULL)", "recovery exercise requests");
    }

    private void run(String sql, String action) {
        try (var connection=database.getConnection();
             var statement=connection.prepareStatement(sql)) {
            statement.setQueryTimeout(30);
            try (var result=statement.executeQuery()) {
                if (result.next() && result.getInt(1)>0)
                    LOG.infof("Recorded %d %s",result.getInt(1),action);
            }
        } catch (SQLException | RuntimeException ex) {
            LOG.error("Scheduled trust review failed, will retry on next poll",ex);
        }
    }
}
