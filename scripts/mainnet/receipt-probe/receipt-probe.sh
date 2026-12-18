#!/usr/bin/env bash
set -euo pipefail

export AWS_TESTNET_PROFILE="${AWS_MAINNET_PROFILE:?set AWS_MAINNET_PROFILE to the AWS CLI profile that pays for the validators}"
source "$(dirname "$0")/../../testnet/aws.sh"

ROOT="${MAINNET_ROOT:?set MAINNET_ROOT to a private directory for validator state}"
HERE="$(cd "$(dirname "$0")" && pwd)"
NAME=goya-receipt-probe
PROBE_REGION=us-west-2
OPS_REGION=us-east-1
TOPIC=goya-mainnet-alerts
VALIDATORS=(v1 v2 v3)
PROBE_DIR=/opt/$NAME
TOOLS="${RECEIPT_PROBE_TOOLS:?set RECEIPT_PROBE_TOOLS to a directory holding x86_64 goya-sign and goya-verify-receipt}"

probe_ssh() {
  ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
    -o "ProxyCommand=aws --profile $PROFILE --region $PROBE_REGION ssm start-session --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p" \
    "ubuntu@$(cat "$ROOT/receipt-probe/instance")" "$@"
}

ensure_role() {
  aws iam get-role --profile "$PROFILE" --role-name $NAME >/dev/null 2>&1 && return
  aws iam create-role --profile "$PROFILE" --role-name $NAME --assume-role-policy-document \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  aws iam put-role-policy --profile "$PROFILE" --role-name $NAME --policy-name put-receipt-metric --policy-document \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cloudwatch:PutMetricData","Resource":"*","Condition":{"StringEquals":{"cloudwatch:namespace":"Goya"}}}]}'
  aws iam attach-role-policy --profile "$PROFILE" --role-name $NAME --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
  aws iam create-instance-profile --profile "$PROFILE" --instance-profile-name $NAME >/dev/null
  aws iam add-role-to-instance-profile --profile "$PROFILE" --instance-profile-name $NAME --role-name $NAME
  sleep 15
}

launch() {
  local ami group instance allocation
  mkdir -p "$ROOT/receipt-probe"
  [ -s "$ROOT/receipt-probe/instance" ] && return
  ensure_role
  aws_in $PROBE_REGION ec2 import-key-pair --key-name $NAME --public-key-material "fileb://$SSH_KEY.pub" >/dev/null
  group=$(aws_in $PROBE_REGION ec2 create-security-group --group-name $NAME \
    --description "Goya receipt probe: no inbound, managed via SSM" --query GroupId --output text)
  ami=$(aws_in $PROBE_REGION ssm get-parameter \
    --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
    --query Parameter.Value --output text)
  instance=$(aws_in $PROBE_REGION ec2 run-instances --image-id "$ami" --instance-type t3.nano \
    --key-name $NAME --security-group-ids "$group" --iam-instance-profile Name=$NAME \
    --metadata-options HttpTokens=required \
    --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=8,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME},{Key=project,Value=goya-mainnet}]" \
    --query 'Instances[0].InstanceId' --output text)
  aws_in $PROBE_REGION ec2 wait instance-running --instance-ids "$instance"
  allocation=$(aws_in $PROBE_REGION ec2 allocate-address --domain vpc --query AllocationId --output text)
  aws_in $PROBE_REGION ec2 associate-address --instance-id "$instance" --allocation-id "$allocation" >/dev/null
  aws_in $PROBE_REGION ec2 describe-addresses --allocation-ids "$allocation" --query 'Addresses[0].PublicIp' --output text > "$ROOT/receipt-probe/ip"
  echo "$instance" > "$ROOT/receipt-probe/instance"
  echo $PROBE_REGION > "$ROOT/receipt-probe/region"
}

prepare_probe() {
  probe_ssh "set -e
    cloud-init status --wait >/dev/null
    command -v aws >/dev/null || sudo snap install aws-cli --classic >/dev/null
    id receipt-probe >/dev/null 2>&1 || sudo useradd --system --create-home --home-dir /var/lib/receipt-probe --shell /usr/sbin/nologin receipt-probe
    sudo install -d -o receipt-probe -g receipt-probe -m 700 $PROBE_DIR /var/lib/receipt-probe/.ssh
    sudo test -e /var/lib/receipt-probe/.ssh/id_ed25519 || sudo -u receipt-probe ssh-keygen -q -t ed25519 -N '' -C $NAME -f /var/lib/receipt-probe/.ssh/id_ed25519"
}

authorize_validators() {
  local tunnel_key probe_ip id known_hosts=""
  tunnel_key=$(probe_ssh "sudo cat /var/lib/receipt-probe/.ssh/id_ed25519.pub")
  probe_ip=$(cat "$ROOT/receipt-probe/ip")
  for id in "${VALIDATORS[@]}"; do
    "${SSH[@]}" "$(host_of "$id")" "set -e
      id receipt-probe >/dev/null 2>&1 || sudo useradd --system --create-home --home-dir /var/lib/receipt-probe --shell /usr/sbin/nologin receipt-probe
      sudo install -d -o receipt-probe -g receipt-probe -m 700 /var/lib/receipt-probe/.ssh
      echo 'restrict,port-forwarding,permitopen=\"127.0.0.1:8080\",command=\"/usr/sbin/nologin\" $tunnel_key' |
        sudo install -o receipt-probe -g receipt-probe -m 600 /dev/stdin /var/lib/receipt-probe/.ssh/authorized_keys"
    known_hosts+="$(public_ip "$id") $("${SSH[@]}" "$(host_of "$id")" 'cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub')"$'\n'
    aws_in "$(cat "$ROOT/$id/region")" lightsail open-instance-public-ports --instance-name "goya-mainnet-$id" \
      --port-info "fromPort=22,toPort=22,protocol=tcp,cidrs=$probe_ip/32" >/dev/null
  done
  printf '%s' "$known_hosts" | probe_ssh "sudo install -o receipt-probe -g receipt-probe -m 600 /dev/stdin /var/lib/receipt-probe/.ssh/known_hosts"
}

install_probe() {
  local id
  for id in "${VALIDATORS[@]}"; do public_ip "$id"; done | probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/validator_hosts"
  probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/validator_keys" < "$ROOT/validator_keys"
  probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/attester_keys" < "$ROOT/attestation_keys"
  probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/mesh-ca.pem" < "$ROOT/tls/ca-cert.pem"
  probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/probe.py" < "$HERE/probe.py"
  probe_ssh "sudo install -o root -g receipt-probe -m 750 /dev/stdin $PROBE_DIR/goya-sign" < "$TOOLS/goya-sign"
  probe_ssh "sudo install -o root -g receipt-probe -m 750 /dev/stdin $PROBE_DIR/goya-verify-receipt" < "$TOOLS/goya-verify-receipt"
  probe_ssh "sudo install -m 644 /dev/stdin /etc/systemd/system/$NAME.service" < "$HERE/$NAME.service"
  probe_ssh "sudo install -m 644 /dev/stdin /etc/systemd/system/$NAME.timer" < "$HERE/$NAME.timer"
  probe_ssh "set -e
    sudo test -e $PROBE_DIR/identity.json || sudo -u receipt-probe sh -c 'umask 077; $PROBE_DIR/goya-sign keygen ml-dsa-65 > $PROBE_DIR/identity.json'
    sudo systemctl daemon-reload
    sudo systemctl start $NAME.service
    sudo systemctl enable --now $NAME.timer
    sudo journalctl -u $NAME --no-pager -n 1 -o cat"
}

ensure_alarm() {
  local topic
  topic=$(aws_in $OPS_REGION sns create-topic --name $TOPIC --query TopicArn --output text)
  aws_in $OPS_REGION cloudwatch put-metric-alarm --alarm-name goya-mainnet-receipt \
    --alarm-description "Goya mainnet: no sealed receipt verified offline by the receipt probe for 2 hours (chain, seals, network or the probe itself)" \
    --namespace Goya --metric-name ReceiptVerified --statistic Sum --period 3600 \
    --evaluation-periods 2 --datapoints-to-alarm 2 --threshold 1 --comparison-operator LessThanThreshold \
    --treat-missing-data breaching --alarm-actions "$topic" --ok-actions "$topic"
}

install_status_list_check() {
  local url=${STATUS_LIST_URL:?set STATUS_LIST_URL to the published issuer status list}
  printf '%s\n' "$url" | probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/status_list_url"
  probe_ssh "sudo install -o root -g receipt-probe -m 640 /dev/stdin $PROBE_DIR/status_list_check.py" < "$HERE/status_list_check.py"
  probe_ssh "sudo install -m 644 /dev/stdin /etc/systemd/system/goya-status-list-check.service" < "$HERE/goya-status-list-check.service"
  probe_ssh "sudo install -m 644 /dev/stdin /etc/systemd/system/goya-status-list-check.timer" < "$HERE/goya-status-list-check.timer"
  probe_ssh "sudo systemctl daemon-reload && sudo systemctl enable --now goya-status-list-check.timer"
}

ensure_status_list_alarm() {
  local topic
  topic=$(aws_in $OPS_REGION sns create-topic --name $TOPIC --query TopicArn --output text)
  aws_in $OPS_REGION cloudwatch put-metric-alarm --alarm-name goya-issuer-status-list \
    --alarm-description "Goya issuer: published status list not republished (iat over 26 h or under 5 days to exp) for 2 hours, or the check itself stopped" \
    --namespace Goya --metric-name IssuerStatusListFresh --statistic Sum --period 3600 \
    --evaluation-periods 2 --datapoints-to-alarm 2 --threshold 1 --comparison-operator LessThanThreshold \
    --treat-missing-data breaching --alarm-actions "$topic" --ok-actions "$topic"
}

host_of() { echo "ubuntu@$(public_ip "$1")"; }

provision() {
  launch
  prepare_probe
  authorize_validators
  install_probe
  ensure_alarm
  install_status_list_check
  ensure_status_list_alarm
}

"$@"
