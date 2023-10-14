
#ifndef __PACKET_KAFKA_APIS_H
#define __PACKET_KAFKA_APIS_H

#include "packet-kafka-common.h"

#define KAFKA_PRODUCE                          0
#define KAFKA_FETCH                            1
#define KAFKA_OFFSETS                          2
#define KAFKA_METADATA                         3
#define KAFKA_LEADER_AND_ISR                   4
#define KAFKA_STOP_REPLICA                     5
#define KAFKA_UPDATE_METADATA                  6
#define KAFKA_CONTROLLED_SHUTDOWN              7
#define KAFKA_OFFSET_COMMIT                    8
#define KAFKA_OFFSET_FETCH                     9
#define KAFKA_FIND_COORDINATOR                10
#define KAFKA_JOIN_GROUP                      11
#define KAFKA_HEARTBEAT                       12
#define KAFKA_LEAVE_GROUP                     13
#define KAFKA_SYNC_GROUP                      14
#define KAFKA_DESCRIBE_GROUPS                 15
#define KAFKA_LIST_GROUPS                     16
#define KAFKA_SASL_HANDSHAKE                  17
#define KAFKA_API_VERSIONS                    18
#define KAFKA_CREATE_TOPICS                   19
#define KAFKA_DELETE_TOPICS                   20
#define KAFKA_DELETE_RECORDS                  21
#define KAFKA_INIT_PRODUCER_ID                22
#define KAFKA_OFFSET_FOR_LEADER_EPOCH         23
#define KAFKA_ADD_PARTITIONS_TO_TXN           24
#define KAFKA_ADD_OFFSETS_TO_TXN              25
#define KAFKA_END_TXN                         26
#define KAFKA_WRITE_TXN_MARKERS               27
#define KAFKA_TXN_OFFSET_COMMIT               28
#define KAFKA_DESCRIBE_ACLS                   29
#define KAFKA_CREATE_ACLS                     30
#define KAFKA_DELETE_ACLS                     31
#define KAFKA_DESCRIBE_CONFIGS                32
#define KAFKA_ALTER_CONFIGS                   33
#define KAFKA_ALTER_REPLICA_LOG_DIRS          34
#define KAFKA_DESCRIBE_LOG_DIRS               35
#define KAFKA_SASL_AUTHENTICATE               36
#define KAFKA_CREATE_PARTITIONS               37
#define KAFKA_CREATE_DELEGATION_TOKEN         38
#define KAFKA_RENEW_DELEGATION_TOKEN          39
#define KAFKA_EXPIRE_DELEGATION_TOKEN         40
#define KAFKA_DESCRIBE_DELEGATION_TOKEN       41
#define KAFKA_DELETE_GROUPS                   42
#define KAFKA_ELECT_LEADERS                   43
#define KAFKA_INC_ALTER_CONFIGS               44
#define KAFKA_ALTER_PARTITION_REASSIGNMENTS   45
#define KAFKA_LIST_PARTITION_REASSIGNMENTS    46
#define KAFKA_OFFSET_DELETE                   47
#define KAFKA_DESCRIBE_CLIENT_QUOTAS          48
#define KAFKA_ALTER_CLIENT_QUOTAS             49
#define KAFKA_DESCRIBE_USER_SCRAM_CREDENTIALS 50
#define KAFKA_ALTER_USER_SCRAM_CREDENTIALS    51
#define KAFKA_VOTE                            52
#define KAFKA_BEGIN_QUORUM_EPOCH              53
#define KAFKA_END_QUORUM_EPOCH                54
#define KAFKA_DESCRIBE_QUORUM                 55
#define KAFKA_ALTER_PARTITION                 56
#define KAFKA_UPDATE_FEATURES                 57
#define KAFKA_ENVELOPE                        58
#define KAFKA_FETCH_SHAPSHOT                  59
#define KAFKA_DESCRIBE_CLUSTER                60
#define KAFKA_DESCRIBE_PRODUCERS              61
#define KAFKA_BROKER_REGISTRATION             62
#define KAFKA_BROKER_HEARTBEAT                63
#define KAFKA_UNREGISTER_BROKER               64
#define KAFKA_DESCRIBE_TRANSACTIONS           65
#define KAFKA_LIST_TRANSACTIONS               66
#define KAFKA_ALLOCATE_PRODUCER_IDS           67
#define KAFKA_CONSUMER_GROUP_HEARTBEAT        68
#define KAFKA_CONSUMER_GROUP_DESCRIBE         69
#define KAFKA_CONTROLLER_REGISTRATION         70

#define KAFKA_GET_TELEMETRY_SUBSCRIPTIONS     71
#define KAFKA_PUSH_TELEMETRY                  72
#define KAFKA_ASSIGN_REPLICAS_TO_DIRS         73
#define KAFKA_LIST_CLIENT_METRICS_RESOURCES   74
#define KAFKA_DESCRIBE_TOPIC_PARTITIONS       75

static int  dissect_kafka_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int  dissect_kafka_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);

static int dissect_kafka_produce_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_produce_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_fetch_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_fetch_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offsets_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offsets_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_metadata_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_metadata_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_leader_and_isr_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_leader_and_isr_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_stop_replica_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_stop_replica_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_update_metadata_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_update_metadata_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_controlled_shutdown_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_controlled_shutdown_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_commit_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_commit_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_fetch_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_fetch_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_find_coordinator_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_find_coordinator_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_join_group_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_join_group_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_heartbeat_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_heartbeat_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_leave_group_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_leave_group_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sync_group_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sync_group_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_groups_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_groups_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_groups_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_groups_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sasl_handshake_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sasl_handshake_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_api_versions_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_api_versions_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_topics_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_topics_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_topics_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_topics_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_records_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_records_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_init_producer_id_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_init_producer_id_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_for_leader_epoch_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_for_leader_epoch_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_add_partitions_to_txn_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_add_partitions_to_txn_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_add_offsets_to_txn_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_add_offsets_to_txn_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_end_txn_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_end_txn_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_write_txn_markers_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_write_txn_markers_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_txn_offset_commit_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_txn_offset_commit_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_acls_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_acls_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_acls_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_acls_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_acls_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_acls_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_configs_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_configs_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_configs_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_configs_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_replica_log_dirs_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_replica_log_dirs_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_log_dirs_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_log_dirs_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_partitions_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_partitions_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sasl_authenticate_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_sasl_authenticate_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_delegation_token_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_create_delegation_token_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_renew_delegation_token_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_renew_delegation_token_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_expire_delegation_token_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_expire_delegation_token_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_delegation_token_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_delegation_token_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_groups_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_delete_groups_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_elect_leaders_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_elect_leaders_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_inc_alter_configs_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_inc_alter_configs_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_partition_reassignments_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_partition_reassignments_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_partition_reassignments_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_partition_reassignments_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_delete_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_offset_delete_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_client_quotas_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_client_quotas_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_client_quotas_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_client_quotas_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_user_scram_credentials_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_user_scram_credentials_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_user_scram_credentials_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_user_scram_credentials_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_vote_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_vote_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_begin_quorum_epoch_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_begin_quorum_epoch_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_end_quorum_epoch_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_end_quorum_epoch_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_quorum_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_quorum_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_partition_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_alter_partition_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_update_features_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_update_features_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_envelope_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_envelope_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_fetch_snapshot_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_fetch_snapshot_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_cluster_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_cluster_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_producers_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_producers_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_broker_registration_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_broker_registration_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_broker_heartbeat_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_broker_heartbeat_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_unregister_broker_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_unregister_broker_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_transactions_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_describe_transactions_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_transactions_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_list_transactions_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_allocate_producer_ids_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_allocate_producer_ids_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_consumer_group_heartbeat_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_consumer_group_heartbeat_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_consumer_group_describe_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_consumer_group_describe_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_controller_registration_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_controller_registration_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_get_telemetry_subscriptions_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_get_telemetry_subscriptions_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_push_telemetry_request(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);
static int dissect_kafka_push_telemetry_response(tvbuff_t*, kafka_packet_info_t*, proto_tree*, int);

#endif /* packet-kafka-apis.h */
