/**
 * Connector SPI, version 1: the read-only contract between the read plane and target connectors.
 *
 * <p>A {@link io.identivyr.connector.spi.Connector} declares what it is, every capability (supported,
 * partial or unsupported), its scope and attribute allow-list, reports health, and discovers by
 * streaming observations into an {@link io.identivyr.connector.spi.ObservationSink}.
 * {@link io.identivyr.connector.spi.DiscoveryRunner} turns one discovery into an announced, batched
 * and closed run, and {@link io.identivyr.connector.spi.ConnectorConformance} checks a connector
 * against the contract.
 *
 * <p>There are no write operations. Framework-free: JDK, model and observation only (ADR-032).
 */
package io.identivyr.connector.spi;
