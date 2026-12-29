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
    }

    void stop(@Observes ShutdownEvent event) {
        if (timer!=null) timer.shutdownNow();
    }

    // One atomic statement. PostgreSQL serializes concurrent pollers per environment.
    void sweep() {
        try (var connection=database.getConnection();
             var statement=connection.prepareStatement("SELECT review_sweep(NULL)")) {
            statement.setQueryTimeout(30);
            try (var result=statement.executeQuery()) {
                if (result.next() && result.getInt(1)>0)
                    LOG.infof("Recorded %d access review events",result.getInt(1));
            }
        } catch (SQLException | RuntimeException ex) {
            LOG.error("Access review sweep failed, will retry on next poll",ex);
        }
    }
}
