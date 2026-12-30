variable "aws_region" {
  description = "AWS region in which to launch the instance."
  type        = string
}

variable "instance_name" {
  type = string
}

variable "instance_type" {
  type = string
}

variable "ssh_public_key_path" {
  description = "Local path to the public key installed on the instance."
  type        = string
}

variable "proxy_tcp_ports" {
  description = "Extra TCP ports opened to the internet for proxy traffic."
  type        = list(number)
  default     = []
}

variable "proxy_udp_ports" {
  description = "Extra UDP ports opened to the internet for proxy traffic."
  type        = list(number)
  default     = []
}
