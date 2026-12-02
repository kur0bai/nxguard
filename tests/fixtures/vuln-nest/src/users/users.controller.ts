import { Controller, Get, Post, Delete, Body, Param, Query } from "@nestjs/common";
import { UsersService } from "./users.service";

interface LooseDto { name: string }

@Controller("users")
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get()
  findAll(@Query("name") name: string) {
    return this.users.search(name);
  }

  @Post()
  create(@Body() body: any) {
    return this.users.create(body);
  }

  @Post("loose")
  createLoose(@Body() dto: LooseDto) {
    return this.users.create(dto);
  }

  @Delete(":id")
  remove(@Param("id") id: string) {
    return this.users.remove(id);
  }
}
