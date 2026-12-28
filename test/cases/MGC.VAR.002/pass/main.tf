variable "typed_string" {
  description = "Primitive string variable"
  type        = string
}

variable "typed_number" {
  description = "Primitive number variable"
  type        = number
}

variable "typed_bool" {
  description = "Primitive bool variable"
  type        = bool
}

variable "typed_list" {
  description = "List variable"
  type        = list(string)
}

variable "typed_map" {
  description = "Map variable"
  type        = map(number)
}

variable "typed_set" {
  description = "Set variable"
  type        = set(string)
}

variable "typed_object" {
  description = "Object variable with optional attribute"
  type = object({
    name = string
    port = optional(number, 443)
    tags = map(string)
  })
}

variable "typed_tuple" {
  description = "Tuple variable"
  type        = tuple([string, number, bool])
}
