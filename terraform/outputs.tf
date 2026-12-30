output "instance_id" {
  value = aws_instance.instance.id
}

output "public_ip" {
  value = aws_instance.instance.public_ip
}

output "ipv6_address" {
  value = one(aws_instance.instance.ipv6_addresses)
}
